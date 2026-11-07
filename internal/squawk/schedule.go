package squawk

import "time"

// MaxInterval bounds the time between two attempts, jitter included.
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

// capInterval keeps d at or under MaxInterval; a value over it is drawn
// from the last tenth below MaxInterval, so pods at the cap still spread.
func capInterval(d time.Duration, r float64) time.Duration {
	if d > MaxInterval {
		d = MaxInterval - time.Duration(float64(MaxInterval)*0.1*r)
	}
	if d < 0 {
		d = 0
	}
	return d
}

// afterSuccess is the wait before the next trade after a success: a fraction
// of expires_in with jitter, no less than the floor, no more than
// MaxInterval. r is uniform in [0, 1).
func (p Policy) afterSuccess(expiresIn time.Duration, r float64) time.Duration {
	f := p.Fraction + p.Jitter*(2*r-1)
	d := time.Duration(float64(expiresIn) * f)
	if d < p.Floor {
		d = p.Floor
	}
	return capInterval(d, r)
}

// afterFailure is the wait after the n-th consecutive failure (n from 0):
// BackoffBase doubled n times up to BackoffCap, with jitter, no more than
// MaxInterval.
func (p Policy) afterFailure(n int, r float64) time.Duration {
	d := p.BackoffBase
	for i := 0; i < n && d < p.BackoffCap; i++ {
		d *= 2
	}
	if d > p.BackoffCap {
		d = p.BackoffCap
	}
	d = time.Duration(float64(d) * (1 + p.BackoffJitter*(2*r-1)))
	return capInterval(d, r)
}

// margin is the startup margin for a token of the given life.
func (p Policy) margin(expiresIn time.Duration) time.Duration {
	if half := expiresIn / 2; half < p.Margin {
		return half
	}
	return p.Margin
}
