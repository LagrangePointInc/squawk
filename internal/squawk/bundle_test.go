package squawk

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"squawk/internal/testauth"
)

// H4: the mounted bundle is read for every attempt, so what it holds now is
// what the next attempt trusts, with no restart. A bundle that cannot be used
// is a failed attempt of class tls that opens no connection.
func TestBundleReadForEveryAttempt(t *testing.T) {
	h := newHarness(t)
	h.setHandler(h.success(1))
	var conns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(h.serve))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{h.auth.ServerCert(t, "localhost")}}
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	u, err := url.Parse(h.cfg.TokenEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	h.cfg.TokenEndpoint = srv.URL + u.Path
	path := h.env[EnvCABundle]
	mount := func(data []byte) {
		t.Helper()
		if err := os.WriteFile(path+".new", data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".new", path); err != nil {
			t.Fatal(err)
		}
	}
	// next is an attempt that began after the call: the one after the next line.
	next := func() map[string]any {
		t.Helper()
		n := len(h.attempts())
		return h.waitAttempts(n + 2)[n+1]
	}
	p := testPolicy()
	p.Floor = 50 * time.Millisecond
	h.start(p)
	want(t, "outcome", h.waitAttempts(1)[0]["outcome"], "success")

	other := testauth.NewAuthority(t)
	h.addSecret(string(other.PEM))
	for _, tc := range []struct {
		name     string
		change   func()
		connects bool
	}{
		{"another authority", func() { mount(other.PEM) }, true},
		{"not a bundle", func() { mount([]byte(h.canary)) }, false},
		{"no file", func() { _ = os.Remove(path) }, false},
	} {
		tc.change()
		a := next()
		want(t, tc.name+": failure_class", a["failure_class"], "tls")
		if _, ok := a["http_status"]; ok {
			t.Errorf("%s: http_status on an attempt that sent nothing", tc.name)
		}
		n, c := len(h.requests()), conns.Load()
		next()
		if got := len(h.requests()); got != n {
			t.Errorf("%s: %d requests reached the endpoint", tc.name, got-n)
		}
		if got := conns.Load() > c; got != tc.connects {
			t.Errorf("%s: a connection was opened = %v, want %v", tc.name, got, tc.connects)
		}
	}
	mount(append(append([]byte{}, other.PEM...), h.auth.PEM...))
	want(t, "outcome with the endpoint's authority mounted beside another", next()["outcome"], "success")
}
