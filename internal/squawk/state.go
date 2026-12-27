package squawk

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"time"
)

// stateFile is the loop's record in squawk's own volume (mounted in squawk's
// container only, living as long as the pod): its evidence of life for the
// liveness probe, what the startup and readiness probes read, and the pod's
// last success, kept across restarts of squawk's container. It holds no
// token and no claim.
const stateFile = "state.json"

type state struct {
	LastSuccess int64  `json:"last_success_ms"`    // the pod's most recent successful trade; 0: never
	TokenExpiry int64  `json:"token_expiry_ms"`    // the token on disk's expiry, counted from its trade; 0: none
	FreshUntil  int64  `json:"fresh_until_ms"`     // the token on disk is current with the margin until this
	LastTick    int64  `json:"last_tick_uptime_s"` // the loop's last tick, by uptime
	LastFailure string `json:"last_failure"`       // failure class code of the last attempt, "" on success
}

func ms(t time.Time) int64 { return t.UnixMilli() }

func fromMS(v int64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return time.UnixMilli(v)
}

// loadState reads the state file. A missing or unreadable file reads as the
// zero state and false.
func loadState(dir string) (state, bool) {
	f, err := os.Open(filepath.Join(dir, stateFile))
	if err != nil {
		return state{}, false
	}
	data, err := io.ReadAll(io.LimitReader(f, 4096))
	_ = f.Close()
	if err != nil {
		return state{}, false
	}
	var s state
	if json.Unmarshal(data, &s) != nil {
		return state{}, false
	}
	return s, true
}

func saveState(dir string, s state) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, stateFile), data)
}
