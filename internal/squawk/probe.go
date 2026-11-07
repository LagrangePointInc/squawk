package squawk

import (
	"os"
	"time"

	"squawk/internal/logline"
)

// Probe names one of the three exec probes.
type Probe int

// The three probes.
const (
	ProbeStartup Probe = iota + 1
	ProbeReadiness
	ProbeLiveness
)

// ProbeFromName maps a probe's command-line name to the probe.
func ProbeFromName(name string) (Probe, bool) {
	switch name {
	case "startup":
		return ProbeStartup, true
	case "readiness":
		return ProbeReadiness, true
	case "liveness":
		return ProbeLiveness, true
	}
	return 0, false
}

// Check runs one probe from squawk's own volume and the token file's
// presence. It returns whether the probe passes and, on failure, the last
// attempt's failure class when there is one (the only output a probe gives).
//
//   - startup passes only when the token file exists and the token squawk
//     wrote has at least the margin of its life left;
//   - readiness fails only while a local check of the projected token fails
//     or the token file cannot be written (from a failed write until a write
//     succeeds, whatever the attempts between them answer); it never fails
//     only because a trade failed or the token was removed at its expiry;
//   - liveness passes while the loop has ticked within the bound, whatever
//     the token endpoint's state.
func Check(p Probe, paths Paths, pol Policy, now time.Time) (bool, logline.FailureClass) {
	st, ok := loadState(paths.StateDir)
	if !ok {
		return false, logline.NoFailure
	}
	last, _ := logline.FailureClassFromCode(st.LastFailure)
	switch p {
	case ProbeStartup:
		fi, err := os.Stat(paths.Token)
		if err == nil && fi.Mode().IsRegular() && st.TokenExpiry != 0 && now.Before(fromMS(st.FreshUntil)) {
			return true, logline.NoFailure
		}
		return false, last
	case ProbeReadiness:
		if last.IsLocal() {
			return false, last
		}
		if st.WriteFailed || last == logline.ClassWriteFailed {
			return false, logline.ClassWriteFailed
		}
		return true, logline.NoFailure
	case ProbeLiveness:
		tick := fromMS(st.LastTick)
		if st.LastTick != 0 && now.Sub(tick) <= pol.LiveBound {
			return true, logline.NoFailure
		}
		return false, logline.NoFailure
	}
	return false, logline.NoFailure
}
