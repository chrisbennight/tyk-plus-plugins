package growth

import (
	"fmt"
	"strings"
	"testing"
)

// recorder keeps Linear's failures without failing the test.
type recorder struct {
	testing.TB
	failures []string
}

func (r *recorder) Errorf(format string, args ...any) {
	r.failures = append(r.failures, fmt.Sprintf(format, args...))
}

var (
	sink []byte
	spin uint64
)

// Each case names the failure Linear must report, by a word of its message,
// or "" when it must report none; work allocating quadratically may also be
// reported as slow.
func TestLinear(t *testing.T) {
	cases := []struct {
		name, want string
		work       func(n int)
	}{
		// Allocating and working in proportion to n.
		{"linear", "", func(n int) {
			var total uint64
			for i := range n * 10000 {
				total += uint64(i)
			}
			spin = total
			sink = make([]byte, 64*n)
		}},
		// Allocating in proportion to the square of n.
		{"quadratic allocation", "allocated", func(n int) {
			for i := range n {
				sink = make([]byte, i)
			}
		}},
		// Working in proportion to the square of n without allocating.
		{"quadratic time", "took", func(n int) {
			var total uint64
			for i := range n * n {
				total += uint64(i)
			}
			spin = total
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := &recorder{TB: t}
			Linear(r, 2000, func(n int) func() { return func() { c.work(n) } })
			got := strings.Join(r.failures, "; ")
			if c.want == "" && got != "" || c.want != "" && !strings.Contains(got, c.want) || c.want == "took" && strings.Contains(got, "allocated") {
				t.Errorf("failures %q, want one mentioning %q", got, c.want)
			}
		})
	}
}
