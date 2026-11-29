// Package growth checks, in tests, that work grows in proportion to its
// input rather than faster.
package growth

import (
	"math"
	"runtime"
	"testing"
	"time"
)

// Linear fails t unless the work that setup prepares for size 4n allocates
// at most eight times the bytes, and takes at most ten times as long, as the
// work for size n. Work proportional to its input grows about fourfold and
// work proportional to its square about sixteenfold, so neither measure
// depends on how fast the machine runs, including under the race detector.
// Bytes allocated are the same on every run; time, the fastest of three
// runs, catches work that grows with the square of the input without
// allocating. Setup builds the input outside the measurement and returns
// the work, which reports its own failures to t.
func Linear(t testing.TB, n int, setup func(n int) func()) {
	t.Helper()
	measure := func(size int) (allocated uint64, fastest time.Duration) {
		work := setup(size)
		fastest = time.Duration(math.MaxInt64)
		for run := range 3 {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			work()
			elapsed := time.Since(start)
			runtime.ReadMemStats(&after)
			if run == 0 {
				allocated = after.TotalAlloc - before.TotalAlloc
			}
			fastest = min(fastest, elapsed)
		}
		return allocated, fastest
	}
	smallBytes, smallTime := measure(n)
	largeBytes, largeTime := measure(4 * n)
	// The runtime allocates a little on its own, notably under the race
	// detector, so work that allocates nothing is not held to a ratio of
	// zero.
	const runtimeBytes = 16 << 10
	if largeBytes > 8*smallBytes+runtimeBytes {
		t.Errorf("four times the input allocated %d bytes rather than %d", largeBytes, smallBytes)
	}
	if largeTime > 10*smallTime {
		t.Errorf("four times the input took %v rather than %v", largeTime, smallTime)
	}
}
