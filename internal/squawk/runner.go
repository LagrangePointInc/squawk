package squawk

import (
	"context"
	"crypto/x509"
	"errors"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"time"

	"github.com/LagrangePointInc/squawk/internal/logline"
)

// Runner is the refresh loop.
type Runner struct {
	Cfg    Config
	Policy Policy
	Log    *logline.Logger
	Now    func() time.Time                     // defaults to time.Now
	Rand   func() float64                       // uniform in [0, 1); defaults to math/rand/v2
	After  func(time.Duration) <-chan time.Time // the loop's wait; defaults to a timer

	st       state // what squawk knows: the token on disk's expiry is its own
	vol      state // what squawk's own volume holds: the last state written, or read at start
	failures int
	// The reads of the two mounted files, and what the newest read of the
	// bundle that has ended gave: at first, what it held at start.
	tokens  reader[tokenRead]
	bundles reader[bundleRead]
	bundle  bundleRead
	saveFn  func(dir string, s state) error // the state write; defaults to saveState (a seam for tests)
	// The token write; defaults to writeFileAtomic (a seam for tests).
	writeTokenFn func(path string, data []byte) error
	// The projected token's read; defaults to readAssertion (a seam for tests).
	readFn func(cfg *Config, now time.Time) (string, logline.FailureClass)
}

// writeToken writes the access token to its file.
func (r *Runner) writeToken(data []byte) error {
	if r.writeTokenFn != nil {
		return r.writeTokenFn(r.Cfg.Token, data)
	}
	return writeFileAtomic(r.Cfg.Token, data)
}

// tokenRead is what one read of the projected token gave, and bundleRead what
// one read of the mounted bundle did.
type (
	tokenRead struct {
		token   string
		failure logline.FailureClass
	}
	bundleRead struct {
		pool *x509.CertPool
		ok   bool
	}
)

// read reads the projected token and runs its local checks. A read that has
// not ended by timeout is a timeout.
func (r *Runner) read(ctx context.Context, now time.Time, timeout <-chan time.Time) (string, logline.FailureClass) {
	v, ended := r.tokens.newest(ctx, timeout, func() (v tokenRead) {
		if r.readFn != nil {
			v.token, v.failure = r.readFn(&r.Cfg, now)
		} else {
			v.token, v.failure = readAssertion(&r.Cfg, now)
		}
		return v
	})
	if !ended {
		return "", logline.ClassTimeout
	}
	return v.token, v.failure
}

// readBundle returns the authorities this attempt trusts, those of the newest
// read of the bundle that has ended by timeout. ok is false when that read
// found the file missing or malformed.
func (r *Runner) readBundle(ctx context.Context, timeout <-chan time.Time) (roots *x509.CertPool, ok bool) {
	b, ended := r.bundles.newest(ctx, timeout, func() (b bundleRead) {
		b.pool, b.ok = loadBundle(r.Cfg.CABundle)
		return b
	})
	if ended {
		r.bundle = b
	}
	return r.bundle.pool, r.bundle.ok
}

// save writes r.st to squawk's own volume.
func (r *Runner) save() error { return r.write(r.st) }

// write writes s to squawk's own volume and, when the write succeeds,
// records that the volume holds s. A failed write leaves the volume as it
// was (the write is atomic).
func (r *Runner) write(s state) error {
	var err error
	if r.saveFn != nil {
		err = r.saveFn(r.Cfg.StateDir, s)
	} else {
		err = saveState(r.Cfg.StateDir, s)
	}
	if err == nil {
		r.vol = s
	}
	return err
}

// lower returns the earlier of a recorded time and t, where 0 records
// nothing (a token squawk does not know of, removed at start; or not
// current): 0 stays 0.
func lower(recorded, t int64) int64 {
	if recorded != 0 && t < recorded {
		return t
	}
	return recorded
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
	r.bundle = bundleRead{r.Cfg.RootCAs, r.Cfg.RootCAs != nil}
	r.st, _ = loadState(r.Cfg.StateDir)
	r.vol = r.st
	removeStaleTemps(filepath.Dir(r.Cfg.Token))
	if r.st.TokenExpiry == 0 {
		// A token file whose expiry squawk does not know is not left for the
		// agent; one squawk wrote and recorded is kept until its expiry.
		r.removeToken()
	}

	// The first tick is recorded before the first attempt, so liveness does
	// not read a previous run's stale tick while that attempt is in flight.
	r.st.LastTick = readClock()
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
		r.st.LastTick = readClock()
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
	assertion, fc := r.read(ctx, now, time.After(r.Policy.RequestTimeout))
	if ctx.Err() != nil {
		return time.Time{}, true
	}
	var roots *x509.CertPool
	if fc == logline.NoFailure {
		wait := min(r.Policy.BundleWait, r.Policy.RequestTimeout-r.now().Sub(start))
		// The bundle is read for every attempt, as the token is: what it holds
		// now is what this attempt trusts. One that cannot be used sends
		// nothing (contract H4).
		var ok bool
		if roots, ok = r.readBundle(ctx, time.After(wait)); !ok {
			fc = logline.ClassTLS
		}
		if ctx.Err() != nil {
			return time.Time{}, true
		}
	}
	if fc == logline.NoFailure {
		// The reads and the request share one bound from the attempt's
		// start: the request is given only what the reads have left of it,
		// and reads that used it all send no request (a timeout). The
		// attempt's deadline is a child of the loop's context: a request it
		// cuts off is a timeout failure with its line, and only the loop's
		// own end returns without one.
		if left := r.Policy.RequestTimeout - r.now().Sub(start); left > 0 {
			actx, cancel := context.WithTimeout(ctx, left)
			res = trade(actx, newHTTPClient(roots, r.Policy.RequestTimeout), r.Cfg.TokenEndpoint, assertion, func() logline.FailureClass {
				return checkAssertion(&r.Cfg, assertion, r.now())
			})
			cancel()
			if ctx.Err() != nil {
				return time.Time{}, true
			}
			fc = res.failure
		} else {
			fc = logline.ClassTimeout
		}
	}
	end, tick := r.now(), readClock()
	var life time.Duration
	if fc == logline.NoFailure {
		// The token's life is counted from the attempt's start, before the
		// request was sent: no later than the endpoint can have started it,
		// however long its answer took. A token whose life so counted is
		// over when the answer arrives is not written.
		life = time.Duration(res.expiresIn) * time.Second
		if !end.Before(start.Add(life)) {
			fc = logline.ClassBadResponse
		}
	}
	expiry, fresh := ms(start.Add(life)), ms(start.Add(life-Margin(life)))
	if fc == logline.NoFailure && (r.vol.TokenExpiry > expiry || r.vol.FreshUntil > fresh) {
		// Before a token is written whose expiry, or whose end of being
		// current with the margin, is earlier than what squawk's own volume
		// records, the volume's record is lowered to it (and to the token
		// on disk now's, which squawk knows): the volume then never says
		// more about the file than either token's own, whatever write
		// fails after, so a restarted container removes the file no later
		// than its own expiry. If this write fails, the token is not
		// written: the attempt is a write_failed failure and the file on
		// disk, and what the volume records for it, stay as they were.
		low := r.st
		low.TokenExpiry, low.FreshUntil = lower(r.st.TokenExpiry, expiry), lower(r.st.FreshUntil, fresh)
		if r.write(low) != nil {
			fc = logline.ClassWriteFailed
		} else {
			r.st = low
		}
	}
	if fc == logline.NoFailure {
		if err := r.writeToken([]byte(res.token)); err != nil {
			fc = logline.ClassWriteFailed
		}
	}
	a := logline.Attempt{Failure: fc, HTTPStatus: res.status, OAuth: res.oauth, RetryCount: r.failures}
	if fc == logline.NoFailure {
		// The trade's time is the attempt's start. The margin and the
		// token's expiry are counted from there, and the next attempt is
		// due by H6's rule from there. The success is recorded in squawk's
		// own volume before it is logged: a state write that fails makes
		// the attempt a write_failed failure, the volume and the line keep
		// the previous success, and the new token's expiry is kept in
		// memory, so this process removes the file just written at its
		// expiry. The volume then still holds the expiry it held before,
		// which the write above has made no later than the new token's: a
		// restarted container removes the file at that expiry, so no later
		// than its own, and earlier when the previous token's expiry was
		// earlier (the safe side). The margin's end kept is the earlier of
		// the two, so it too is never later than the new token's own.
		prev := r.st
		r.st.LastSuccess, r.st.TokenExpiry, r.st.FreshUntil = ms(start), expiry, fresh
		r.st.LastFailure = ""
		r.st.LastTick = tick
		if r.save() != nil {
			r.st = prev
			r.st.TokenExpiry, r.st.FreshUntil = expiry, lower(prev.FreshUntil, fresh)
			fc = logline.ClassWriteFailed
			a.Failure = fc
		}
	}
	if fc == logline.NoFailure {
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
	r.st.LastTick = tick
	if fc != logline.NoFailure {
		// After a success the volume already holds this: no second write
		// before the line.
		_ = r.save()
	}
	a.NextAttempt = next
	a.LastSuccess = fromMS(r.st.LastSuccess)
	r.Log.Attempt(a)
	return next, false
}
