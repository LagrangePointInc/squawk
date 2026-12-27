//go:build !linux

package squawk

import "time"

// readClock off Linux, where squawk is only built and tested, is the wall clock.
func readClock() tick { return tick{time.Now().UnixMilli(), "wall"} }
