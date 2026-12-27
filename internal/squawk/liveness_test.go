package squawk

import (
	"testing"
	"time"
)

// H8: liveness counts a tick within the bound of now, on either side of it.
func TestLivenessBoundHoldsOnBothSides(t *testing.T) {
	dir := t.TempDir()
	tick := time.UnixMilli(time.Now().UnixMilli())
	if err := saveState(dir, state{LastTick: ms(tick)}); err != nil {
		t.Fatal(err)
	}
	bound := DefaultPolicy.LiveBound
	for _, tc := range []struct {
		after time.Duration // now, counted from the tick
		pass  bool
	}{
		{0, true}, {bound, true}, {-bound, true},
		{bound + time.Millisecond, false}, {-bound - time.Millisecond, false}, {-24 * time.Hour, false},
	} {
		if ok, _ := Check(ProbeLiveness, Paths{StateDir: dir}, DefaultPolicy, tick.Add(tc.after)); ok != tc.pass {
			t.Errorf("liveness %v from the last tick = %v, want %v", tc.after, ok, tc.pass)
		}
	}
}
