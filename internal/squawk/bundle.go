package squawk

import (
	"context"
	"crypto/x509"
	"time"
)

// bundleRead is what one read of the mounted bundle gave.
type bundleRead struct {
	pool *x509.CertPool
	ok   bool
}

// readBundle returns the authorities this attempt trusts: what the bundle's
// file holds now, read within d. ok is false when the file is missing or
// malformed, or when ctx ended. The read runs beside the loop, so one that
// does not end (a mount that hangs) holds the loop up for d and no longer:
// the attempt then goes on with the authorities last read whole. One read at
// most is under way. One begun by an earlier attempt brings what the file may
// have held then: newer than what was read before it, so it is kept, but not
// what the file holds now, so the file is read again.
func (r *Runner) readBundle(ctx context.Context, d time.Duration) (roots *x509.CertPool, ok bool) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	for {
		mine := r.reading == nil
		if mine {
			c := make(chan bundleRead, 1)
			r.reading = c
			go func(path string) {
				pool, ok := loadBundle(path)
				c <- bundleRead{pool, ok}
			}(r.Cfg.CABundle)
		}
		select {
		case b := <-r.reading:
			r.reading = nil
			if b.ok {
				r.Cfg.RootCAs = b.pool
			}
			if !mine {
				continue
			}
			return b.pool, b.ok
		case <-timer.C:
			return r.Cfg.RootCAs, true
		case <-ctx.Done():
			return nil, false
		}
	}
}
