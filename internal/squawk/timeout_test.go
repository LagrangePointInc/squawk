package squawk

import (
	"context"
	"github.com/LagrangePointInc/squawk/internal/logline"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// A 200 answer the attempt's own bound cuts off is a timeout, whatever part of
// it had arrived, with no http_status: a 200 says nothing until its body has
// come. An error answer cut off the same way is http_error with its status: the
// endpoint has answered other than success, and only its reason is not known
// ("other"), whatever came of it. A 200 answer that the
// endpoint itself cut short is bad_response.
func TestAnswerCutOffByTheBound(t *testing.T) {
	// hold sends a status and the start of a body, then nothing until squawk
	// gives up.
	hold := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
		}
	}
	cut := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = io.WriteString(w, `{"access_token":`)
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}
	cutReason := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(400)
		_, _ = io.WriteString(w, `{"error":"invalid_client"}`)
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		class   string
		status  any
		oauth   any
	}{
		{"headers, then nothing", hold(200, ""), "timeout", nil, nil},
		{"headers and part of a body", hold(200, `{"access_token":"at`), "timeout", nil, nil},
		{"control: the endpoint cuts its own body", cut, "bad_response", float64(200), nil},
		{"an error answer, headers only", hold(503, ""), "http_error", float64(503), "other"},
		{"an error answer and a whole reason, held open", hold(400, `{"error":"invalid_client"}`), "http_error", float64(400), "other"},
		{"an error answer and a whole reason, which the endpoint cuts", cutReason, "http_error", float64(400), "other"},
		{"an error answer and part of its reason", hold(400, `{"error":"invalid_cl`), "http_error", float64(400), "other"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.setHandler(tc.handler)
			p := testPolicy()
			p.RequestTimeout = 500 * time.Millisecond
			h.start(p)
			a := h.waitAttempts(1)[0]
			h.stop()
			want(t, "failure_class", a["failure_class"], tc.class)
			want(t, "http_status", a["http_status"], tc.status)
			want(t, "oauth_error", a["oauth_error"], tc.oauth)
		})
	}
}

// late answers only once the request's bound has ended: the answer that races
// the cut, made certain.
type late struct{ body string }

func (l late) RoundTrip(r *http.Request) (*http.Response, error) {
	<-r.Context().Done()
	return &http.Response{StatusCode: 200, Header: http.Header{}, Request: r, Body: io.NopCloser(strings.NewReader(l.body))}, nil
}

func TestAnswerRacingTheBoundIsATimeout(t *testing.T) {
	for _, body := range []string{"", "{}", `{"access_token":"at","expires_in":0}`} {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		res := trade(ctx, &http.Client{Transport: late{body}}, "https://localhost/token", "a.b.c", func() logline.FailureClass { return logline.NoFailure })
		cancel()
		if res.failure.Code() != "timeout" || res.status != 0 || res.token != "" {
			t.Errorf("answer %q at the bound: class %s, status %d", body, res.failure.Code(), res.status)
		}
	}
}
