// Package growth checks, in tests, that work grows in proportion to its
// input rather than faster.
package growth

import (
	"runtime"
	"syscall"
	"testing"
	"time"
)

// minCPU is the CPU time the work for the smaller size is repeated to fill,
// so that collector cycles and timer resolution average out rather than
// landing on one measurement.
const minCPU = 20 * time.Millisecond

// Linear fails t unless the work that setup prepares for size 4n allocates
// at most eight times the bytes, and uses at most ten times the CPU time, of
// the work for size n. Work proportional to its input grows about fourfold
// and work proportional to its square about sixteenfold, so neither measure
// depends on how fast the machine runs, including under the race detector.
//
// Bytes allocated catch work that grows by building ever larger values. CPU
// time catches work that grows without allocating. It is the process's own
// CPU time, not elapsed time, so time spent waiting while other test
// processes run is not counted. Each measurement repeats the work as many
// times as the smaller size needs to fill minCPU, the two sizes run
// alternately, and each measure keeps its smallest result, so a burst of
// load on the machine cannot fall on one size alone. Setup builds the input
// outside the measurement and returns the work, which reports its own
// failures to t.
func Linear(t testing.TB, n int, setup func(n int) func()) {
	t.Helper()
	small, large := setup(n), setup(4*n)
	repeats := 1
	for {
		if _, used := measure(t, small, repeats); used >= minCPU || repeats >= 1<<20 {
			break
		}
		repeats *= 2
	}
	var smallBytes, largeBytes uint64 = 1<<64 - 1, 1<<64 - 1
	var smallTime, largeTime time.Duration = 1<<63 - 1, 1<<63 - 1
	for range 3 {
		bytes, used := measure(t, small, repeats)
		smallBytes, smallTime = min(smallBytes, bytes), min(smallTime, used)
		bytes, used = measure(t, large, repeats)
		largeBytes, largeTime = min(largeBytes, bytes), min(largeTime, used)
	}
	// The runtime allocates a little on its own, notably under the race
	// detector, so work that allocates nothing is not held to a ratio of
	// zero.
	const runtimeBytes = 16 << 10
	if largeBytes > 8*smallBytes+runtimeBytes {
		t.Errorf("four times the input allocated %d bytes rather than %d", largeBytes, smallBytes)
	}
	if largeTime > 10*smallTime {
		t.Errorf("four times the input took %v of CPU time rather than %v", largeTime, smallTime)
	}
}

// measure runs work the given number of times and returns the bytes it
// allocated and the CPU time the process used meanwhile. It first collects
// garbage left by earlier work, so the collector's background work for that
// garbage is not counted against this run. A collection inside the measured
// interval would add the same fixed cost, scanning the test's own live
// data, to both sizes and pull their ratio towards one; the collections the
// work itself triggers are counted, since repeating to minCPU makes both
// sizes allocate enough to trigger them in proportion to their garbage.
func measure(t testing.TB, work func(), repeats int) (uint64, time.Duration) {
	t.Helper()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := cpuTime(t)
	for range repeats {
		work()
	}
	used := cpuTime(t) - start
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc, used
}

// cpuTime returns the CPU time the process has used, in user and kernel
// mode.
func cpuTime(t testing.TB) time.Duration {
	t.Helper()
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		t.Fatalf("reading CPU time: %v", err)
	}
	return time.Duration(usage.Utime.Nano() + usage.Stime.Nano())
}
