package squawk

import "time"

// MaxInterval bounds the time between two attempts, jitter included: between
// their starts and between their attempt lines.
const MaxInterval = 5 * time.Minute

// Policy holds the loop's timings. DefaultPolicy is what the binary uses;
// tests shorten the timings, never MaxInterval.
type Policy struct {
	Fraction       float64       // re-trade at this fraction of expires_in ...
	Jitter         float64       // ... plus or minus this fraction of expires_in
	Floor          time.Duration // never re-trade sooner than this after a success
	BackoffBase    time.Duration // first back-off after a failure
	BackoffCap     time.Duration // back-off before jitter stops growing here
	BackoffJitter  float64       // back-off varies by plus or minus this fraction
	Margin         time.Duration // startup needs this much of the token's life left (at most half its life)
	Tick           time.Duration // the loop wakes at least this often
	LiveBound      time.Duration // liveness fails when the loop has not ticked for longer; above RequestTimeout
	RequestTimeout time.Duration // bound on one request, connect to last byte
}

// DefaultPolicy is the binary's policy.
var DefaultPolicy = Policy{
	Fraction:       0.6,
	Jitter:         0.1,
	Floor:          10 * time.Second,
	BackoffBase:    1 * time.Second,
	BackoffCap:     240 * time.Second,
	BackoffJitter:  0.25,
	Margin:         30 * time.Second,
	Tick:           5 * time.Second,
	LiveBound:      60 * time.Second,
	RequestTimeout: 30 * time.Second,
}

// scheduleSlack is kept back from MaxInterval for the token write, the log
// line and the loop's wake-up, which the request bound does not cover.
const scheduleSlack = time.Second

// maxWait is the longest time from one attempt's start to the next's:
// MaxInterval less the request bound and scheduleSlack. Each attempt's line
// is written at most a request bound and the slack after its start, so
// consecutive starts and consecutive attempt lines both stay within
// MaxInterval, jitter included.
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

// nextAttempt is when the attempt that started at start and ended at end is
// followed: wait d after end, but never later than maxWait after start.
func (p Policy) nextAttempt(start, end time.Time, d time.Duration, r float64) time.Time {
	return end.Add(capInterval(d, p.maxWait()-end.Sub(start), r))
}

// afterSuccess is the wait before the next trade after a success: a fraction
// of expires_in with jitter, no less than the floor, no more than maxWait.
// r is uniform in [0, 1).
func (p Policy) afterSuccess(expiresIn time.Duration, r float64) time.Duration {
	f := p.Fraction + p.Jitter*(2*r-1)
	d := time.Duration(float64(expiresIn) * f)
	if d < p.Floor {
		d = p.Floor
	}
	return capInterval(d, p.maxWait(), r)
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

// margin is the startup margin for a token of the given life.
func (p Policy) margin(expiresIn time.Duration) time.Duration {
	if half := expiresIn / 2; half < p.Margin {
		return half
	}
	return p.Margin
}
