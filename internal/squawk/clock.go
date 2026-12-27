package squawk

import "time"

// tick is one reading of the clock that liveness counts by, with the clock's
// name, so that readings of two clocks are never compared. The zero tick is a
// clock that could not be read.
type tick struct {
	MS    int64  `json:"ms"`
	Clock string `json:"clock"`
}

// within reports whether t is no more than bound before now. A tick of another
// clock, or a clock that could not be read, is no evidence of life: false.
func (t tick) within(now tick, bound time.Duration) bool {
	since := now.MS - t.MS
	return t.Clock != "" && t.Clock == now.Clock && since >= 0 && since <= bound.Milliseconds()
}
