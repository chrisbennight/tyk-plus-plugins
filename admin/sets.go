package main

import (
	"errors"
	"slices"
	"sync"

	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/policy"
)

// cachedSets is how many compiled policy sets the dashboard keeps: the
// active set, and the set a page was made from when an approval is checked
// against it after the active set has moved on.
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

	mu sync.Mutex
	// sets holds the most recently used set first.
	sets []*cachedSet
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

func newSetCache(store string) *setCache { return &setCache{store: store, loadSet: policy.LoadSet} }

// load returns a set as policy.LoadSet does. Callers must not change the
// snapshot or manifest it returns, which other requests share.
func (c *setCache) load(name string) (*policy.Snapshot, policy.Manifest, error) {
	c.mu.Lock()
	if i := slices.IndexFunc(c.sets, func(s *cachedSet) bool { return s.name == name }); i >= 0 {
		s := c.sets[i]
		c.sets = slices.Insert(slices.Delete(c.sets, i, i+1), 0, s)
		c.mu.Unlock()
		<-s.done
		return s.snapshot, s.manifest, s.err
	}
	s := &cachedSet{name: name, done: make(chan struct{})}
	c.sets = slices.Insert(c.sets, 0, s)
	if len(c.sets) > cachedSets {
		c.sets = c.sets[:cachedSets]
	}
	c.mu.Unlock()

	// A failed or abandoned load is forgotten before waiting requests are
	// released, so the next request reads the set again. A panic still
	// reaches the request that loaded the set.
	loaded := false
	defer func() {
		if !loaded {
			if s.err == nil {
				s.err = errLoadAbandoned
			}
			c.mu.Lock()
			c.sets = slices.DeleteFunc(c.sets, func(e *cachedSet) bool { return e == s })
			c.mu.Unlock()
		}
		close(s.done)
	}()
	s.snapshot, s.manifest, s.err = c.loadSet(c.store, name)
	loaded = s.err == nil
	return s.snapshot, s.manifest, s.err
}
