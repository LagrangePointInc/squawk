package squawk

import (
	"syscall"
	"time"
)

// uptime is the time since the machine, or its sandbox, started, in whole
// seconds. Setting the machine's clock does not move it, and squawk's loop and
// its probes, which are separate processes, read the same. Where the call is
// refused, both read the wall clock instead.
func uptime() int64 {
	var info syscall.Sysinfo_t
	if syscall.Sysinfo(&info) != nil {
		return time.Now().Unix()
	}
	return int64(info.Uptime)
}
