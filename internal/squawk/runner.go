package squawk

import (
	"context"
	"errors"
	"io/fs"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"squawk/internal/logline"
)

// Runner is the refresh loop.
type Runner struct {
	Cfg    Config
	Policy Policy
	Log    *logline.Logger
	Now    func() time.Time                     // defaults to time.Now
	Rand   func() float64                       // uniform in [0, 1); defaults to math/rand/v2
	After  func(time.Duration) <-chan time.Time // the loop's wait; defaults to a timer

	client   *http.Client
	st       state
	failures int
	saveFn   func(dir string, s state) error // the state write; defaults to saveState (a seam for tests)
}

// save writes r.st to squawk's own volume.
func (r *Runner) save() error {
	if r.saveFn != nil {
		return r.saveFn(r.Cfg.StateDir, r.st)
	}
	return saveState(r.Cfg.StateDir, r.st)
}

// LastSuccessFromState reads the pod's last success from squawk's own
// volume, for the start line (zero when absent: a new pod).
func LastSuccessFromState(dir string) time.Time {
	s, _ := loadState(dir)
	return fromMS(s.LastSuccess)
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runner) after(d time.Duration) (<-chan time.Time, func()) {
	if r.After != nil {
		return r.After(d), func() {}
	}
	t := time.NewTimer(d)
	return t.C, func() { t.Stop() }
}

func (r *Runner) rand() float64 {
	if r.Rand != nil {
		return r.Rand()
	}
	return rand.Float64()
}

// Run trades until ctx is done, then writes the stop line and returns. It
// does not write the start line (the caller does, before the configuration
// is checked).
func (r *Runner) Run(ctx context.Context) {
	r.client = newHTTPClient(r.Cfg.RootCAs, r.Policy.RequestTimeout)
	r.st, _ = loadState(r.Cfg.StateDir)
	removeStaleTemps(filepath.Dir(r.Cfg.Token))
	if r.st.TokenExpiry == 0 {
		// A token file whose expiry squawk does not know is not left for the
		// agent; one squawk wrote and recorded is kept until its expiry.
		r.removeToken()
	}

	// The first tick is recorded before the first attempt, so liveness does
	// not read a previous run's stale tick while that attempt is in flight.
	r.st.LastTick = ms(r.now())
	_ = r.save()

	next := r.now()
	for {
		now := r.now()
		// At its expiry the token is removed; a removal that fails leaves the
		// expiry pending, and it is tried again at every tick until the file
		// is gone.
		if r.st.TokenExpiry != 0 && !now.Before(fromMS(r.st.TokenExpiry)) && r.removeToken() {
			r.st.TokenExpiry, r.st.FreshUntil = 0, 0
			r.Log.TokenRemoved(fromMS(r.st.LastSuccess))
		}
		if !now.Before(next) {
			n, done := r.attempt(ctx, now)
			if done {
				break
			}
			next = n
		}
		r.st.LastTick = ms(r.now())
		_ = r.save()

		wait := next.Sub(r.now())
		if wait > r.Policy.Tick {
			wait = r.Policy.Tick
		}
		if wait < 0 {
			wait = 0
		}
		c, stop := r.after(wait)
		select {
		case <-ctx.Done():
			stop()
		case <-c:
		}
		if ctx.Err() != nil {
			break
		}
	}
	_ = r.save()
	r.Log.Stop(fromMS(r.st.LastSuccess))
}

// removeToken removes the token file and reports whether it is gone (an
// absent file counts as removed).
func (r *Runner) removeToken() bool {
	err := os.Remove(r.Cfg.Token)
	return err == nil || errors.Is(err, fs.ErrNotExist)
}

// attempt runs one attempt and returns when the next is due. done is true
// when ctx ended during the attempt; nothing is logged for it.
func (r *Runner) attempt(ctx context.Context, now time.Time) (next time.Time, done bool) {
	var res tradeResult
	start := r.now()
	assertion, fc := readAssertion(&r.Cfg, now)
	if fc == logline.NoFailure {
		res = trade(ctx, r.client, r.Cfg.TokenEndpoint, assertion)
		if ctx.Err() != nil {
			return time.Time{}, true
		}
		fc = res.failure
	}
	end := r.now()
	if fc == logline.NoFailure {
		if err := writeFileAtomic(r.Cfg.Token, []byte(res.token)); err != nil {
			fc = logline.ClassWriteFailed
		}
	}
	a := logline.Attempt{Failure: fc, HTTPStatus: res.status, OAuth: res.oauth, RetryCount: r.failures}
	if fc == logline.NoFailure {
		// The trade's time is the attempt's start. The margin is counted
		// from there (no later than the endpoint counts the token's life),
		// and the next attempt is due by H6's rule from there, so two
		// attempts' starts are never more than MaxInterval apart. The token
		// is removed at its life counted from the answer (no earlier than
		// its own expiry).
		life := time.Duration(res.expiresIn) * time.Second
		r.st.LastSuccess = ms(start)
		r.st.TokenExpiry = ms(end.Add(life))
		r.st.FreshUntil = ms(start.Add(life - Margin(life)))
		r.failures = 0
		a.ExpiresIn = res.expiresIn
		next = start.Add(r.Policy.afterSuccess(life, r.rand()))
		if next.Before(end) {
			next = end
		}
	} else {
		rnd := r.rand()
		next = r.Policy.nextAttempt(start, end, r.Policy.afterFailure(r.failures, rnd), rnd)
		r.failures++
	}
	r.st.LastFailure = fc.Code()
	r.st.LastTick = ms(end)
	_ = r.save()
	a.NextAttempt = next
	a.LastSuccess = fromMS(r.st.LastSuccess)
	r.Log.Attempt(a)
	return next, false
}
