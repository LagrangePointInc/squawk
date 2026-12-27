package squawk

import (
	"context"
	"time"
)

// reader reads a file beside the loop, so that a read that does not end (a
// mount that hangs) cannot hold the loop up. One read at most is under way.
type reader[T any] struct{ under chan T }

// newest returns what the newest read that has ended gave; ended is false when
// none has. It waits for a read begun by this call, until timeout or ctx's
// end. One begun by an earlier call may bring what the file held then, so when
// it ends the file is read again. When timeout comes, a read that has ended by
// then still counts, whichever of the two came first.
func (r *reader[T]) newest(ctx context.Context, timeout <-chan time.Time, read func() T) (v T, ended bool) {
	for {
		mine := r.under == nil
		if mine {
			c := make(chan T, 1)
			r.under = c
			go func() { c <- read() }()
		}
		select {
		case v = <-r.under:
			r.under, ended = nil, true
			if mine {
				return v, ended
			}
		case <-timeout:
			select {
			case v = <-r.under:
				r.under, ended = nil, true
			default:
			}
			return v, ended
		case <-ctx.Done():
			return v, ended
		}
	}
}
