//go:build !unix

package memtest

import "time"

var start = time.Now()

func processorTime() time.Duration { return time.Since(start) }
