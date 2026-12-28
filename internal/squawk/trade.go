package squawk

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"time"

	"github.com/LagrangePointInc/squawk/internal/logline"
	wire "github.com/LagrangePointInc/squawk/trade"
)

// tradeResult is the outcome of one request, in the log's codes. Only token
// carries text from the endpoint, and it goes to the token file and nowhere
// else.
type tradeResult struct {
	token     string
	expiresIn int64
	failure   logline.FailureClass
	status    int
	oauth     logline.OAuthError
}

// newHTTPClient builds the client for the token endpoint, which is reached
// under its own name.
func newHTTPClient(roots *x509.CertPool, timeout time.Duration) *http.Client {
	return wire.NewHTTPClient(roots, timeout, "")
}

// trade sends the one request (package trade) as squawk and puts its outcome
// in the log's codes. check runs the assertion's local checks as of the moment
// it is called: when the body, which alone holds the assertion, is first read
// to be sent, with the connection already made, since the files' reads and the
// connection take time. An assertion that fails is not sent.
func trade(ctx context.Context, client *http.Client, endpoint, assertion string, check func() logline.FailureClass) tradeResult {
	r := wire.Do(ctx, client, endpoint, assertion, "squawk/"+logline.SquawkVersion, func() error {
		if fc := check(); fc != logline.NoFailure {
			return notSent{fc}
		}
		return nil
	})
	var held notSent
	if errors.As(r.Check, &held) {
		return tradeResult{failure: held.failure}
	}
	if r.Cut {
		// A body that did not come to its end gives the log no reason, even when
		// what came of it reads as one.
		r.OAuth = wire.OAuthOther
	}
	return tradeResult{
		token:     r.Token,
		expiresIn: r.ExpiresIn,
		failure:   failureClass(r.Failure),
		status:    r.Status,
		oauth:     oauthError(r.OAuth),
	}
}

// notSent carries the log's class of a failed check through package trade.
type notSent struct{ failure logline.FailureClass }

func (notSent) Error() string { return "the assertion is not sent" }

// failureClass is the log's class of the same name. A failure the log had no
// class for would be a connect failure, never a success; a test holds that
// there is none but Held, which trade answers before it asks here.
func failureClass(f wire.Failure) logline.FailureClass {
	if f == wire.NoFailure {
		return logline.NoFailure
	}
	if c, ok := logline.FailureClassFromCode(f.Code()); ok {
		return c
	}
	return logline.ClassConnect
}

func oauthError(o wire.OAuthError) logline.OAuthError {
	if o == (wire.OAuthError{}) {
		return logline.OAuthError{}
	}
	return logline.OAuthErrorFromCode(o.Code())
}
