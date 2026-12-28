package squawk

import (
	"net/http"
	"testing"

	"github.com/LagrangePointInc/squawk/internal/logline"
	wire "github.com/LagrangePointInc/squawk/trade"
)

// Every outcome of package trade has a code of the same name in the log.
func TestTradeCodesAreTheLogs(t *testing.T) {
	if failureClass(wire.NoFailure) != logline.NoFailure {
		t.Error("no failure is a failure in the log")
	}
	for _, f := range []wire.Failure{wire.DNS, wire.Connect, wire.Timeout, wire.TLS, wire.HTTPError, wire.BadResponse} {
		if got := failureClass(f).Code(); got != f.Code() || got == "" {
			t.Errorf("trade's %q is %q in the log", f.Code(), got)
		}
	}
	if oauthError(wire.OAuthError{}) != (logline.OAuthError{}) {
		t.Error("an absent OAuth error is present in the log")
	}
	for _, code := range []string{"invalid_request", "invalid_client", "invalid_grant", "unauthorized_client",
		"unsupported_grant_type", "invalid_scope", "server_error", "temporarily_unavailable", "anything else"} {
		want := code
		if code == "anything else" {
			want = "other"
		}
		if got := oauthError(wire.OAuthErrorFromCode(code)).Code(); got != want {
			t.Errorf("trade's %q is %q in the log, want %q", code, got, want)
		}
	}
}

// squawk names itself to the endpoint by its own version.
func TestTradeNamesSquawk(t *testing.T) {
	h := newHarness(t)
	agents := make(chan string, 16)
	h.setHandler(func(w http.ResponseWriter, r *http.Request) {
		agents <- r.Header.Get("User-Agent")
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	h.start(testPolicy())
	h.waitAttempts(1)
	h.stop()
	if got := <-agents; got != "squawk/"+logline.SquawkVersion {
		t.Errorf("User-Agent %q", got)
	}
}
