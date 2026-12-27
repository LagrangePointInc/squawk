//go:build !linux

package squawk

import "time"

// uptime off Linux, where squawk is only built and tested, is the wall clock.
func uptime() int64 { return time.Now().Unix() }
