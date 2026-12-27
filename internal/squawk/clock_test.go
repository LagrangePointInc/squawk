package squawk

import (
	"testing"
	"time"
)

// H8: liveness follows the loop, not the machine's clock. While the loop
// ticks it passes, however far the clock is set, back or forward.
func TestLivenessHoldsWhenTheClockIsSet(t *testing.T) {
	h := newHarness(t)
	h.start(testPolicy())
	h.waitAttempts(1)
	for _, step := range []time.Duration{0, -24 * time.Hour, -90 * time.Second, 90 * time.Second, 24 * time.Hour} {
		if ok, _ := Check(ProbeLiveness, h.cfg.Paths, testPolicy(), time.Now().Add(step)); !ok {
			t.Errorf("liveness fails with the loop ticking and the clock set by %v", step)
		}
	}
}
