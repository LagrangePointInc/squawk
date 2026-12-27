package squawk

import (
	"testing"
	"time"
)

// H8: a loop that has not ticked for longer than the bound fails liveness,
// and no setting of the machine's clock hides it.
func TestLivenessFailsWhenTheLoopStops(t *testing.T) {
	dir := t.TempDir()
	bound := int64(DefaultPolicy.LiveBound / time.Second)
	for _, tc := range []struct {
		since int64 // seconds since the last tick
		pass  bool
	}{{0, true}, {bound - 1, true}, {bound + 1, false}, {24 * 3600, false}, {-3600, false}} {
		if err := saveState(dir, state{LastTick: uptime() - tc.since}); err != nil {
			t.Fatal(err)
		}
		for _, step := range []time.Duration{0, -24 * time.Hour, 24 * time.Hour} {
			if ok, _ := Check(ProbeLiveness, Paths{StateDir: dir}, DefaultPolicy, time.Now().Add(step)); ok != tc.pass {
				t.Errorf("liveness %d s after the last tick, the clock set by %v = %v, want %v", tc.since, step, ok, tc.pass)
			}
		}
	}
}
