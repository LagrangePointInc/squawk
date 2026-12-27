package squawk

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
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

// H4: a bundle counts only whole: certificates, with nothing but blank space
// between and around them.
func TestBundleCountsOnlyWhole(t *testing.T) {
	h := newHarness(t)
	path := h.env[EnvCABundle]
	a, b := string(h.auth.PEM), string(testauth.NewAuthority(t).PEM)
	for _, tc := range []struct {
		name, data string
		ok         bool
	}{
		{"one", a, true},
		{"two", a + b, true},
		{"blank lines, no last newline", "\n" + a + "\r\n\n" + strings.TrimSpace(b), true},
		{"Windows line ends", strings.ReplaceAll(a+b, "\n", "\r\n"), true},
		{"the second cut in its text", a + b[:len(b)/2], false},
		{"the second cut in its last line", a + b[:len(b)-10], false},
		{"the first cut", a[:len(a)/2] + "\n" + b, false},
		{"the first cut before its second line", a[:28] + b, false},
		{"text before", "# an authority\n" + a, false},
		{"text between", a + "# an authority\n" + b, false},
		{"text after", a + "# the end\n", false},
		{"zero bytes after", a + "\x00\x00", false},
		{"blank", "\n\n", false},
	} {
		if err := os.WriteFile(path, []byte(tc.data), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, ok := loadBundle(path); ok != tc.ok {
			t.Errorf("%s: taken = %v, want %v", tc.name, ok, tc.ok)
		}
	}
}

// hang puts a file at path whose read waits for a writer, and returns what
// ends that read with data.
func hang(t *testing.T, path string) (end func(data []byte)) {
	t.Helper()
	if err := syscall.Mkfifo(path+".pipe", 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := os.OpenFile(path+".pipe", os.O_RDWR, 0) // held open, so the read finds no end either
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	if err := os.Rename(path+".pipe", path); err != nil {
		t.Fatal(err)
	}
	return func(data []byte) {
		t.Helper()
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// H4: a read of the bundle that does not end holds nothing up: the loop
// ticks, trades with the authorities last read whole, and stops when asked.
func TestBundleReadThatHangs(t *testing.T) {
	h := newHarness(t)
	h.setHandler(h.success(1))
	p := testPolicy()
	p.Floor = 50 * time.Millisecond
	h.start(p)
	h.waitAttempts(1)
	hang(t, h.env[EnvCABundle])
	n := len(h.attempts())
	if !waitFor(10*time.Second, func() bool { return len(h.attempts()) >= n+3 }) {
		t.Fatal("the loop stands still behind the read of the bundle")
	}
	for _, a := range h.attempts()[n:] {
		want(t, "outcome while the read hangs", a["outcome"], "success")
	}
	if ok, _ := h.probe(ProbeLiveness); !ok {
		t.Error("liveness fails while the read hangs")
	}
}

// H4: which authorities an attempt gets when reads end late or not at all.
func TestBundleReadThatEndsLate(t *testing.T) {
	h := newHarness(t)
	path := h.env[EnvCABundle]
	var pem [3][]byte
	var pool [3]*x509.CertPool
	for i := range pem {
		pem[i] = testauth.NewAuthority(t).PEM
		if err := os.WriteFile(path, pem[i], 0o600); err != nil {
			t.Fatal(err)
		}
		pool[i], _ = loadBundle(path)
	}
	r := &Runner{Cfg: h.cfg}
	read := func(what string, d time.Duration, want *x509.CertPool) {
		t.Helper()
		if got, ok := r.readBundle(t.Context(), d); !ok || !got.Equal(want) {
			t.Errorf("%s: not the authorities wanted (ok %v)", what, ok)
		}
	}
	const short, long = 50 * time.Millisecond, 10 * time.Second
	read("a whole file", long, pool[2])
	endFirst := hang(t, path)
	read("the read hangs: the last one read whole", short, pool[2])
	under := r.reading
	read("it still hangs", short, pool[2])
	if r.reading != under {
		t.Error("a second read was begun beside the one under way")
	}
	endSecond := hang(t, path)
	endFirst(pem[0])
	read("the first read ended late, the next hangs: what the first brought", time.Second, pool[0])
	if r.reading == nil {
		t.Error("the file was not read again after the late read")
	}
	if err := os.WriteFile(path+".new", pem[1], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
	endSecond(pem[2])
	read("the second read ended late: what the file holds now", long, pool[1])

	hang(t, path)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, ok := r.readBundle(ctx, long); ok || got != nil {
		t.Error("a read goes on after the loop's end")
	}
}
