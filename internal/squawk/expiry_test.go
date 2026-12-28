package squawk

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/LagrangePointInc/squawk/internal/logline"
)

// H1: a projected token past its own expiry is not sent, however long after
// the attempt's start it runs out: while a file is read, or while the
// connection is made.
func TestTokenThatRunsOutIsNotSent(t *testing.T) {
	const slow = 2500 * time.Millisecond
	for _, tc := range []struct {
		name          string
		read, connect time.Duration
		http2         bool
		life          time.Duration
		class         string // "": a success
	}{
		{"during the read", slow, 0, false, 2 * time.Second, "token_expired"},
		{"during the connection, HTTP/1.1", 0, slow, false, 2 * time.Second, "token_expired"},
		{"during the connection, HTTP/2", 0, slow, true, 2 * time.Second, "token_expired"},
		{"control: a token that lasts", slow, slow, true, time.Minute, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			srv := httptest.NewUnstartedServer(http.HandlerFunc(h.serve))
			srv.EnableHTTP2 = tc.http2
			srv.TLS = &tls.Config{
				Certificates: []tls.Certificate{h.auth.ServerCert(t, "localhost")},
				GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
					time.Sleep(tc.connect)
					return nil, nil
				},
			}
			srv.StartTLS()
			t.Cleanup(srv.Close)
			u, err := url.Parse(h.cfg.TokenEndpoint)
			if err != nil {
				t.Fatal(err)
			}
			h.cfg.TokenEndpoint = srv.URL + u.Path
			c := h.goodClaims()
			c["exp"] = time.Now().Add(tc.life).Unix()
			h.writeAssertion(c)
			p := testPolicy()
			p.RequestTimeout = 10 * time.Second
			h.run(&Runner{Cfg: h.cfg, Policy: p, Log: h.logger, readFn: func(cfg *Config, now time.Time) (string, logline.FailureClass) {
				tok, fc := readAssertion(cfg, now)
				time.Sleep(tc.read)
				return tok, fc
			}})
			a := h.waitAttempts(1)[0]
			h.stop()
			got, _ := a["failure_class"].(string)
			want(t, "failure_class", got, tc.class)
			if _, ok := a["http_status"]; ok && tc.class != "" {
				t.Error("http_status on an attempt that sent no token")
			}
			sent := 0
			for _, r := range h.requests() {
				if r.body != "" {
					sent++
				}
			}
			if (sent > 0) != (tc.class == "") {
				t.Errorf("the token was sent %d times", sent)
			}
		})
	}
}
