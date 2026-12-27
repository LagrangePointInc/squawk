package squawk

import "time"

// MaxInterval bounds the time between two attempts, jitter included: between
// their starts and between their attempt lines, whatever each attempt's read
// and request take up to the request bound, while squawk's own disk writes,
// its line and its wake-ups between two lines finish within scheduleSlack.
// The schedule keeps it by starting the next attempt, after a success or a
// failure, no later than maxWait after the previous attempt's start.
const MaxInterval = 5 * time.Minute

// The margin (H6): M is the larger of marginMin and expires_in divided by
// marginDivisor. A token is current with the margin while at least M of its
// life, counted from its trade, is left.
const (
	marginMin     = 30 * time.Second
	marginDivisor = 5
)

// Margin is the margin M for a token of life e.
func Margin(e time.Duration) time.Duration {
	if m := e / marginDivisor; m > marginMin {
		return m
	}
	return marginMin
}

// Policy holds the loop's timings. DefaultPolicy is what the binary uses;
// tests shorten the timings, never MaxInterval or the margin.
type Policy struct {
	Fraction       float64       // re-trade at this fraction of expires_in ...
	Jitter         float64       // ... plus or minus this fraction of expires_in
	Floor          time.Duration // never re-trade sooner than this after a success
	BackoffBase    time.Duration // first back-off after a failure
	BackoffCap     time.Duration // back-off before jitter stops growing here
	BackoffJitter  float64       // back-off varies by plus or minus this fraction
	Tick           time.Duration // the loop wakes at least this often
	LiveBound      time.Duration // liveness fails when the loop has not ticked for longer; above RequestTimeout
	BundleWait     time.Duration // an attempt waits this long for the bundle's read, within RequestTimeout
	RequestTimeout time.Duration // bound on one attempt's token read and request together, from the attempt's start
}

// DefaultPolicy is the binary's policy. The re-trade band (0.5 to 0.7 of
// expires_in) and the 10 s floor are the contract's (H6).
var DefaultPolicy = Policy{
	Fraction:       0.6,
	Jitter:         0.1,
	Floor:          10 * time.Second,
	BackoffBase:    1 * time.Second,
	BackoffCap:     240 * time.Second,
	BackoffJitter:  0.25,
	Tick:           5 * time.Second,
	LiveBound:      60 * time.Second,
	BundleWait:     5 * time.Second,
	RequestTimeout: 30 * time.Second,
}

// scheduleSlack is the room kept back from MaxInterval for squawk's own disk
// writes (the lowering, token and state writes and the tick's state write),
// its line and the loop's wake-ups, which the request bound does not cover.
// Nothing in squawk bounds them: the ceiling holds while they finish within
// this room, and not past it (contract H6).
const scheduleSlack = 10 * time.Second

// maxWait is the longest time from an attempt's start, a success or a
// failure, to the next attempt's start: MaxInterval less the request bound
// and scheduleSlack. An attempt's read and request end no later than a
// request bound after its start, and its line follows them after its own
// writes, so consecutive starts and consecutive attempt lines both stay
// within MaxInterval, jitter included, whatever each read and request take,
// while squawk's own writes and wake-ups between two lines finish within
// scheduleSlack.
func (p Policy) maxWait() time.Duration {
	d := MaxInterval - p.RequestTimeout - scheduleSlack
	if d < 0 {
		d = 0
	}
	return d
}

// capInterval keeps d at or under limit; a value over it is drawn from the
// last tenth below limit, so pods at the cap still spread.
func capInterval(d, limit time.Duration, r float64) time.Duration {
	if limit < 0 {
		limit = 0
	}
	if d > limit {
		d = limit - time.Duration(float64(limit)*0.1*r)
	}
	if d < 0 {
		d = 0
	}
	return d
}

// nextAttempt is when the failed attempt that started at start and ended at
// end is followed: wait d after end, but never later than maxWait after
// start.
func (p Policy) nextAttempt(start, end time.Time, d time.Duration, r float64) time.Time {
	return end.Add(capInterval(d, p.maxWait()-end.Sub(start), r))
}

// afterSuccess is H6's rule: the time from a successful trade to the next
// attempt, for a token of life e and a jitter draw r uniform in [0, 1). A
// fraction of e between Fraction-Jitter and Fraction+Jitter (0.5 to 0.7),
// but no later than e less the margin and no later than maxWait (MaxInterval
// less the request bound and the reserved room, counted from the success's
// attempt start), and no sooner than the floor, the floor prevailing if they
// meet.
func (p Policy) afterSuccess(e time.Duration, r float64) time.Duration {
	d := time.Duration(float64(e) * (p.Fraction + p.Jitter*(2*r-1)))
	if limit := e - Margin(e); d > limit {
		d = limit
	}
	if limit := p.maxWait(); d > limit {
		d = limit
	}
	if d < p.Floor {
		d = p.Floor
	}
	return d
}

// afterFailure is the wait after the n-th consecutive failure (n from 0):
// BackoffBase doubled n times up to BackoffCap, with jitter, no more than
// maxWait.
func (p Policy) afterFailure(n int, r float64) time.Duration {
	d := p.BackoffBase
	for i := 0; i < n && d < p.BackoffCap; i++ {
		d *= 2
	}
	if d > p.BackoffCap {
		d = p.BackoffCap
	}
	d = time.Duration(float64(d) * (1 + p.BackoffJitter*(2*r-1)))
	return capInterval(d, p.maxWait(), r)
}
