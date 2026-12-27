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
// It writes nothing anywhere.
//
//   - startup passes when a token is on disk that is current with the margin
//     (at least M of its life, counted from its trade, left), or when squawk's
//     own volume records a success earlier in this pod's life; so the first
//     start is held until a success, and a container restarted mid-life
//     during an outage is not;
//   - readiness passes on the same terms, so once startup has passed it
//     never falls: not on a failed trade, a local check's failure, a failed
//     write or the token's removal at its expiry. Loss shows in the log line;
//   - liveness passes while the loop has ticked within the bound, whatever
//     the token endpoint's state. A tick further ahead of now than the bound
//     is no evidence either; a running loop's next tick replaces it.
func Check(p Probe, paths Paths, pol Policy, now time.Time) (bool, logline.FailureClass) {
	st, ok := loadState(paths.StateDir)
	if !ok {
		return false, logline.NoFailure
	}
	last, _ := logline.FailureClassFromCode(st.LastFailure)
	switch p {
	case ProbeStartup, ProbeReadiness:
		if st.LastSuccess != 0 || currentWithMargin(paths, st, now) {
			return true, logline.NoFailure
		}
		return false, last
	case ProbeLiveness:
		since := now.Sub(fromMS(st.LastTick))
		if st.LastTick != 0 && since <= pol.LiveBound && since >= -pol.LiveBound {
			return true, logline.NoFailure
		}
		return false, logline.NoFailure
	}
	return false, logline.NoFailure
}

// currentWithMargin reports whether the token file exists and the token
// squawk recorded for it has at least the margin of its life left at now.
func currentWithMargin(paths Paths, st state, now time.Time) bool {
	if st.TokenExpiry == 0 || st.FreshUntil == 0 || now.After(fromMS(st.FreshUntil)) || !now.Before(fromMS(st.TokenExpiry)) {
		return false
	}
	fi, err := os.Stat(paths.Token)
	return err == nil && fi.Mode().IsRegular()
}
