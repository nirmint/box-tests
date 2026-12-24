// Package memtest measures memory and work, for tests that prove how much one message of a stranger can cost.
package memtest

import (
	"runtime"
	"time"
)

// Allocated runs f and returns how many bytes it allocated in total: at least as much as it held at any one time.
// With the race detector it returns 0: that build throws away part of the memory it could use again, at random, so the
// count would say nothing about f.
func Allocated(f func()) int64 {
	if raceDetector {
		f()
		return 0
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return int64(after.TotalAlloc - before.TotalAlloc)
}

// Busy runs f and returns how long processors worked for this program meanwhile. Other programs on the machine hardly
// change it, so a limit on it holds on a busy machine too.
func Busy(f func()) time.Duration {
	before := processorTime()
	f()
	return processorTime() - before
}
