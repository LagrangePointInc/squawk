package squawk

import (
	"testing"
	"time"
)

// H8: a loop that has not ticked for longer than the bound fails liveness,
// and no setting of the machine's clock hides it. A tick of another clock and
// a clock that could not be read have one outcome: they are no evidence of
// life, and liveness fails.
func TestLivenessFailsWhenTheLoopStops(t *testing.T) {
	now, bound := readClock(), DefaultPolicy.LiveBound.Milliseconds()
	if now.Clock == "" {
		t.Fatal("the clock could not be read")
	}
	ago := func(ms int64) tick { return tick{now.MS - ms, now.Clock} }
	for _, tc := range []struct {
		name string
		last tick
		pass bool
	}{
		{"just now", ago(0), true},
		{"well within the bound", ago(bound - 5000), true},
		{"past the bound", ago(bound + 1), false},
		{"a day ago", ago(24 * 3600 * 1000), false},
		{"ahead", ago(-3600 * 1000), false},
		{"the same number of another clock", tick{now.MS, "other"}, false},
		{"the loop could not read its clock", tick{}, false},
	} {
		dir := t.TempDir()
		if err := saveState(dir, state{LastTick: tc.last}); err != nil {
			t.Fatal(err)
		}
		for _, step := range []time.Duration{0, -24 * time.Hour, 24 * time.Hour} {
			if ok, _ := Check(ProbeLiveness, Paths{StateDir: dir}, DefaultPolicy, time.Now().Add(step)); ok != tc.pass {
				t.Errorf("%s, the time set by %v: liveness = %v, want %v", tc.name, step, ok, tc.pass)
			}
		}
		if tc.last.within(tick{}, DefaultPolicy.LiveBound) {
			t.Errorf("%s: passes with the probe's clock unreadable", tc.name)
		}
	}
}
