package main

import (
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/policy"
)

// loadCounts counts a set cache's loads by set name.
type loadCounts struct {
	mu     sync.Mutex
	counts map[string]int
}

func (l *loadCounts) of(set string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.counts[set]
}

// countingCache returns a set cache whose loads are counted and answered by
// load.
func countingCache(load func(set string) (*policy.Snapshot, error)) (*setCache, *loadCounts) {
	counts := &loadCounts{counts: map[string]int{}}
	c := newSetCache("unused")
	c.loadSet = func(_, set string) (*policy.Snapshot, policy.Manifest, error) {
		counts.mu.Lock()
		counts.counts[set]++
		counts.mu.Unlock()
		snapshot, err := load(set)
		return snapshot, policy.Manifest{Label: set}, err
	}
	return c, counts
}

func TestSetCacheCompilesASetOnce(t *testing.T) {
	c, counts := countingCache(func(string) (*policy.Snapshot, error) { return &policy.Snapshot{}, nil })
	first, manifest, err := c.load("a")
	if err != nil || manifest.Label != "a" {
		t.Fatalf("load: %v %v", manifest, err)
	}
	second, _, _ := c.load("a")
	if first != second || counts.of("a") != 1 {
		t.Fatalf("the set was compiled %d times; same snapshot: %v", counts.of("a"), first == second)
	}
}

func TestSetCacheKeepsTheTwoMostRecentSets(t *testing.T) {
	c, counts := countingCache(func(string) (*policy.Snapshot, error) { return &policy.Snapshot{}, nil })
	c.load("a")
	c.load("b")
	c.load("a") // a is now the most recent, so c evicts b
	c.load("c")
	c.load("a")
	c.load("b")
	if counts.of("a") != 1 || counts.of("b") != 2 || counts.of("c") != 1 {
		t.Fatalf("loads a=%d b=%d c=%d", counts.of("a"), counts.of("b"), counts.of("c"))
	}
}

func TestSetCacheReadsAFailedSetAgain(t *testing.T) {
	fail := true
	c, counts := countingCache(func(string) (*policy.Snapshot, error) {
		if fail {
			return nil, &policy.NotReadyError{Reason: "incomplete"}
		}
		return &policy.Snapshot{}, nil
	})
	if _, _, err := c.load("a"); err == nil {
		t.Fatal("an incomplete set loaded")
	}
	fail = false
	if snapshot, _, err := c.load("a"); err != nil || snapshot == nil {
		t.Fatalf("the set was not read again: %v", err)
	}
	if counts.of("a") != 2 {
		t.Fatalf("loads %d, want 2", counts.of("a"))
	}
}

func TestSetCacheSharesOneCompilation(t *testing.T) {
	release := make(chan struct{})
	c, counts := countingCache(func(string) (*policy.Snapshot, error) {
		<-release
		return &policy.Snapshot{}, nil
	})
	const requests = 8
	waiting := make(chan struct{}, requests)
	c.waiting = func(string) { waiting <- struct{}{} }
	results := make(chan *policy.Snapshot, requests)
	for range requests {
		go func() {
			snapshot, _, _ := c.load("a")
			results <- snapshot
		}()
	}
	// One request loads the set; the others wait for it.
	for range requests - 1 {
		<-waiting
	}
	close(release)
	first := <-results
	for range requests - 1 {
		if <-results != first {
			t.Fatal("requests got different snapshots")
		}
	}
	if counts.of("a") != 1 {
		t.Fatalf("the set was compiled %d times", counts.of("a"))
	}
}

func TestSetCacheForgetsAPanickedLoad(t *testing.T) {
	panicking := true
	c, counts := countingCache(func(string) (*policy.Snapshot, error) {
		if panicking {
			panic("compile failed")
		}
		return &policy.Snapshot{}, nil
	})
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("the panic did not reach the loading request")
			}
		}()
		c.load("a")
	}()
	panicking = false
	if _, _, err := c.load("a"); err != nil {
		t.Fatalf("the set was not read again: %v", err)
	}
	if counts.of("a") != 2 {
		t.Fatalf("loads %d, want 2", counts.of("a"))
	}
}

// A waiting request sees an error rather than a missing set when the load
// it waited for ends without a result.
func TestSetCacheWaitersSeeAnAbandonedLoad(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	c, counts := countingCache(func(string) (*policy.Snapshot, error) {
		close(started)
		<-release
		panic("compile failed")
	})
	waiting := make(chan struct{}, 1)
	c.waiting = func(string) { waiting <- struct{}{} }
	go func() {
		defer func() { recover() }()
		c.load("a")
	}()
	<-started
	waited := make(chan error)
	go func() {
		_, _, err := c.load("a")
		waited <- err
	}()
	<-waiting
	close(release)
	if err := <-waited; !errors.Is(err, errLoadAbandoned) {
		t.Fatalf("waiter got %v", err)
	}
	if counts.of("a") != 1 {
		t.Fatalf("the set was compiled %d times", counts.of("a"))
	}
}

// The dashboard shows a newly activated set on the next page view, though
// it keeps the set it compiled before.
func TestDashboardFollowsTheActiveSet(t *testing.T) {
	d := newDashboard(t)
	cookie, _ := d.signIn(viewer)
	first := active(t, d.cfg.store)
	if page := body(t, d.get("/", cookie)); !strings.Contains(page, first) {
		t.Fatalf("the overview does not show the active set %s", first)
	}
	source := t.TempDir()
	_, contents, err := policy.ReadSet(d.cfg.store, first)
	if err != nil {
		t.Fatal(err)
	}
	contents["rules.cedar"] = []byte("permit (principal, action, resource);\n// a second set\n")
	for name, data := range contents {
		if err := os.WriteFile(filepath.Join(source, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	second, err := policy.Promote(d.cfg.store, source, "second", time.Now)
	if err != nil || second == first {
		t.Fatalf("promote: %s %v", second, err)
	}
	if page := body(t, d.get("/", cookie)); !strings.Contains(page, second) || !strings.Contains(page, "second") {
		t.Fatalf("the overview does not show the new set %s", second)
	}
}

// A load in progress is not pushed out by other sets loading meanwhile, so
// a later request for it waits rather than compiling it again.
func TestSetCacheKeepsALoadInProgress(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	c, counts := countingCache(func(set string) (*policy.Snapshot, error) {
		if set == "a" {
			close(started)
			<-release
		}
		return &policy.Snapshot{}, nil
	})
	first := make(chan *policy.Snapshot)
	go func() {
		snapshot, _, _ := c.load("a")
		first <- snapshot
	}()
	<-started
	c.load("b")
	c.load("c")
	c.load("d")
	second := make(chan *policy.Snapshot)
	go func() {
		snapshot, _, _ := c.load("a")
		second <- snapshot
	}()
	close(release)
	if <-first != <-second || counts.of("a") != 1 {
		t.Fatalf("set a was compiled %d times", counts.of("a"))
	}
}

// A load that fails does not push out a set that works.
func TestSetCacheKeepsWorkingSetsWhenALoadFails(t *testing.T) {
	c, counts := countingCache(func(set string) (*policy.Snapshot, error) {
		if set == "bad" {
			return nil, errors.New("rejected")
		}
		return &policy.Snapshot{}, nil
	})
	c.load("a")
	c.load("b")
	c.load("bad")
	c.load("a")
	c.load("b")
	if counts.of("a") != 1 || counts.of("b") != 1 {
		t.Fatalf("loads a=%d b=%d, want 1 each", counts.of("a"), counts.of("b"))
	}
}

// An evicted set is not kept alive by the cache's storage.
func TestSetCacheReleasesEvictedSets(t *testing.T) {
	c, _ := countingCache(func(string) (*policy.Snapshot, error) { return &policy.Snapshot{}, nil })
	evicted, _, _ := c.load("a")
	c.load("b")
	c.load("c")
	for _, s := range c.sets[:cap(c.sets)] {
		if s != nil && s.snapshot == evicted {
			t.Fatal("the evicted set is still referenced")
		}
	}
	if len(c.sets) != cachedSets {
		t.Fatalf("keeps %d sets", len(c.sets))
	}
}

// Approvals made against sets that are no longer active are refused before
// their sets are loaded, so they do not push the active set out of the
// cache and make the next page view compile it again.
func TestStaleApprovalsKeepTheActiveSetCached(t *testing.T) {
	d := newDashboard(t)
	fp := d.queue("change", changedChange)
	cookie, csrf := d.signIn(reviewer)
	var old []string
	for _, label := range []string{"second", "third"} {
		old = append(old, active(t, d.cfg.store))
		source := t.TempDir()
		_, contents, err := policy.ReadSet(d.cfg.store, active(t, d.cfg.store))
		if err != nil {
			t.Fatal(err)
		}
		contents["rules.cedar"] = []byte("permit (principal, action, resource);\n// " + label + "\n")
		for name, data := range contents {
			if err := os.WriteFile(filepath.Join(source, name), data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := policy.Promote(d.cfg.store, source, label, time.Now); err != nil {
			t.Fatal(err)
		}
	}
	current := active(t, d.cfg.store)
	counts := &loadCounts{counts: map[string]int{}}
	load := d.server.sets.loadSet
	d.server.sets.loadSet = func(root, set string) (*policy.Snapshot, policy.Manifest, error) {
		counts.mu.Lock()
		counts.counts[set]++
		counts.mu.Unlock()
		return load(root, set)
	}
	body(t, d.get("/", cookie))
	for _, base := range old {
		res := d.post("/decide", cookie, url.Values{"csrf": {csrf}, "proxy": {"governed"}, "tool": {"change"}, "fingerprint": {fp}, "base": {base}, "action": {"approve"}})
		if !strings.HasSuffix(res.Header.Get("Location"), "done=stale") {
			t.Fatalf("an approval against %s: %d %s", base, res.StatusCode, res.Header.Get("Location"))
		}
	}
	body(t, d.get("/", cookie))
	if counts.of(current) != 1 || counts.of(old[0]) != 0 || counts.of(old[1]) != 0 {
		t.Fatalf("loads: %v", counts.counts)
	}
}
