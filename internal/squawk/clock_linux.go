package squawk

import (
	"syscall"
	"unsafe"
)

const clockMonotonic = 1 // CLOCK_MONOTONIC, <linux/time.h>

// readClock reads the kernel's monotonic clock, the one Go's own timers run
// by. Setting the machine's time does not move it, it stands still while the
// machine sleeps, and squawk's loop and its probes, which are separate
// processes, read the same. Go's standard library has no call for its bare
// value: this is the one use of unsafe in squawk (TestSourceRules).
func readClock() tick {
	var ts syscall.Timespec
	if _, _, e := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, clockMonotonic, uintptr(unsafe.Pointer(&ts)), 0); e != 0 {
		return tick{}
	}
	return tick{ts.Nano() / 1e6, "monotonic"}
}
