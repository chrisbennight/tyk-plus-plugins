package main

import (
	"errors"
	"slices"
	"sync"

	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/policy"
)

// cachedSets is how many compiled policy sets the dashboard keeps: the
// active set, and the one before it, so pages still being read when a
// decision or a roll back changes the active set do not compile it again.
// Approvals and revocations load their set only once it is checked to be
// the active one.
const cachedSets = 2

// setCache keeps the policy sets the dashboard has compiled, by set name.
// A set's files are stored under the name of their content and checked
// against it on every read, so a name that loaded once always loads the same
// set; gateways rely on the same rule when they skip a set they have already
// evaluated. Compiling a set reads every approved tool's input schema, which
// takes about 0.2 s for 1,000 typical tools, so pages reuse the compiled set
// rather than compiling it for each request.
//
// Only a set that loaded is kept. A set that is not complete yet, or fails
// to load, is read again by the next request. Requests that ask for a set
// being compiled wait for that compilation rather than starting another.
type setCache struct {
	store string
	// loadSet is policy.LoadSet, replaced in tests.
	loadSet func(root, set string) (*policy.Snapshot, policy.Manifest, error)
	// waiting, when set, is called as a request starts waiting for a load
	// in progress, so tests can tell it is waiting.
	waiting func(set string)

	mu sync.Mutex
	// sets holds the compiled sets, the most recently used first. Only a
	// load that succeeded joins it, so a load in progress or one that fails
	// never pushes out a set that works.
	sets []*cachedSet
	// loading holds the loads in progress, by set name.
	loading map[string]*cachedSet
}

type cachedSet struct {
	name     string
	done     chan struct{}
	snapshot *policy.Snapshot
	manifest policy.Manifest
	err      error
}

// errLoadAbandoned is the error requests waiting for a set see when its
// load ended without a result, as when it panicked.
var errLoadAbandoned = errors.New("the policy set could not be loaded")

func newSetCache(store string) *setCache {
	return &setCache{store: store, loadSet: policy.LoadSet, loading: map[string]*cachedSet{}}
}

// load returns a set as policy.LoadSet does. Callers must not change the
// snapshot or manifest it returns, which other requests share.
func (c *setCache) load(name string) (*policy.Snapshot, policy.Manifest, error) {
	c.mu.Lock()
	if i := slices.IndexFunc(c.sets, func(s *cachedSet) bool { return s.name == name }); i >= 0 {
		s := c.sets[i]
		c.sets = slices.Insert(slices.Delete(c.sets, i, i+1), 0, s)
		c.mu.Unlock()
		return s.snapshot, s.manifest, nil
	}
	if s := c.loading[name]; s != nil {
		c.mu.Unlock()
		if c.waiting != nil {
			c.waiting(name)
		}
		<-s.done
		return s.snapshot, s.manifest, s.err
	}
	s := &cachedSet{name: name, done: make(chan struct{})}
	c.loading[name] = s
	c.mu.Unlock()

	// The load leaves loading before waiting requests are released. A
	// failed or abandoned load is not kept, so the next request reads the
	// set again; a panic still reaches the request that loaded the set.
	loaded := false
	defer func() {
		c.mu.Lock()
		delete(c.loading, name)
		if loaded {
			// A new slice, so the backing array of the old one does not
			// keep an evicted set alive.
			c.sets = append([]*cachedSet{s}, c.sets[:min(len(c.sets), cachedSets-1)]...)
		} else if s.err == nil {
			s.err = errLoadAbandoned
		}
		c.mu.Unlock()
		close(s.done)
	}()
	s.snapshot, s.manifest, s.err = c.loadSet(c.store, name)
	loaded = s.err == nil
	return s.snapshot, s.manifest, s.err
}
