package growth

import (
	"testing"
)

// recorder reports whether Linear failed, without failing the test.
type recorder struct {
	testing.TB
	failed bool
}

func (r *recorder) Errorf(string, ...any) { r.failed = true }

var sink []byte

func TestLinear(t *testing.T) {
	cases := []struct {
		name string
		work func(n int)
		fail bool
	}{
		// Allocating in proportion to n.
		{"linear", func(n int) {
			for range n {
				sink = make([]byte, 16<<10)
			}
		}, false},
		// Allocating in proportion to the square of n.
		{"quadratic allocation", func(n int) {
			for i := range n {
				sink = make([]byte, 64*i)
			}
		}, true},
		// Working in proportion to the square of n without allocating.
		{"quadratic time", func(n int) {
			total := 0
			for i := range n * n {
				total += i
			}
			sink = sink[:min(total, 0)]
		}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := &recorder{TB: t}
			Linear(r, 2000, func(n int) func() { return func() { c.work(n) } })
			if r.failed != c.fail {
				t.Errorf("failed %v, want %v", r.failed, c.fail)
			}
		})
	}
}
