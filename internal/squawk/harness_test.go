package squawk

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/LagrangePointInc/squawk/internal/logline"
	"github.com/LagrangePointInc/squawk/internal/testauth"
)

// recorded is one request the fake endpoint received.
type recorded struct {
	method, path, rawQuery, body string
	header                       http.Header
	form                         url.Values
}

// harness is one test's fake token endpoint, throwaway authority, files and
// runner. Every harness plants canaries: in the configuration's values (the
// endpoint's path, the audience, the subject, every file path), in each
// assertion (a claim, and the header's key ID), in every response's headers,
// in error_description and error bodies, and in every access token. At the
// end of the test it requires that squawk's whole log holds none of them and
// that every line has exactly its kind's fields.
type harness struct {
	t        *testing.T
	canary   string
	auth     *testauth.Authority
	srv      *httptest.Server
	env      map[string]string
	cfg      Config
	log      *testauth.SyncBuffer
	logger   *logline.Logger
	dir      string
	issuedAt time.Time

	mu      sync.Mutex
	secrets []string
	reqs    []recorded
	handler http.HandlerFunc
	runs    int             // loops started (each writes one start line and, stopped, one stop line)
	wants   []testauth.Want // the records the scenario states it must produce

	cancel context.CancelFunc
	done   chan struct{}
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, log: &testauth.SyncBuffer{}}
	h.canary = testauth.Canary(t)
	h.addSecret(h.canary)
	h.auth = testauth.NewAuthority(t)
	h.addSecret(string(h.auth.PEM))
	h.srv = httptest.NewUnstartedServer(http.HandlerFunc(h.serve))
	h.srv.TLS = &tls.Config{Certificates: []tls.Certificate{h.auth.ServerCert(t, "localhost")}}
	h.srv.StartTLS()
	t.Cleanup(h.srv.Close)

	h.dir = filepath.Join(t.TempDir(), h.canary)
	for _, d := range []string{"assertion", "token", "state"} {
		if err := os.MkdirAll(filepath.Join(h.dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	bundle := filepath.Join(h.dir, "ca.pem")
	if err := os.WriteFile(bundle, h.auth.PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	h.env = map[string]string{
		EnvTokenEndpoint:    h.srv.URL + "/realms/" + h.canary + "/protocol/openid-connect/token",
		EnvCABundle:         bundle,
		EnvExpectedAudience: "https://issuer.example.com/realms/" + h.canary,
		EnvExpectedSubject:  "system:serviceaccount:" + h.canary + ":app",
		EnvAssertionPath:    filepath.Join(h.dir, "assertion", "token"),
		EnvTokenPath:        filepath.Join(h.dir, "token", "token"),
		EnvStateDir:         filepath.Join(h.dir, "state"),
	}
	for _, v := range h.env {
		h.addSecret(v)
	}
	cfg, _, ok := LoadConfig(func(k string) string { return h.env[k] })
	if !ok {
		t.Fatal("the harness's configuration was refused")
	}
	h.cfg = cfg
	h.logger = logline.New(h.log, time.Now)
	h.setHandler(h.success(300))
	h.writeAssertion(h.goodClaims())
	t.Cleanup(func() {
		h.stop()
		out := h.log.Bytes()
		testauth.CheckNoSecrets(t, "squawk's log", out, h.allSecrets())
		h.checkRecords(out)
	})
	return h
}

// expect states records the scenario must produce, beside the start and
// stop line of each loop it ran, which the harness states itself.
func (h *harness) expect(w ...testauth.Want) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.wants = append(h.wants, w...)
}

// checkRecords runs the schema check with the records the scenario states.
// A scenario that ran no loop and states no record must have written
// nothing at all: not a line, not a blank line.
func (h *harness) checkRecords(out []byte) {
	h.t.Helper()
	h.checkRecordsTo(h.t, out)
}

// checkRecordsTo is checkRecords reporting to t.
func (h *harness) checkRecordsTo(t testauth.Reporter, out []byte) {
	t.Helper()
	h.mu.Lock()
	runs, wants := h.runs, append([]testauth.Want(nil), h.wants...)
	h.mu.Unlock()
	if runs == 0 && len(wants) == 0 {
		if len(out) != 0 {
			t.Errorf("a scenario that ran no loop wrote %d bytes", len(out))
		}
		return
	}
	wants = append(wants, testauth.Exactly("start", runs), testauth.Exactly("stop", runs))
	testauth.CheckLines(t, out, wants...)
}

func (h *harness) addSecret(s string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.secrets = append(h.secrets, s)
}

func (h *harness) allSecrets() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.secrets...)
}

func (h *harness) setHandler(f http.HandlerFunc) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.handler = f
}

func (h *harness) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	form, _ := url.ParseQuery(string(body))
	h.mu.Lock()
	h.reqs = append(h.reqs, recorded{r.Method, r.URL.Path, r.URL.RawQuery, string(body), r.Header.Clone(), form})
	f := h.handler
	h.mu.Unlock()
	w.Header().Set("X-Debug", h.canary)
	w.Header().Set("WWW-Authenticate", `Bearer error_description="`+h.canary+`"`)
	f(w, r)
}

func (h *harness) requests() []recorded {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]recorded(nil), h.reqs...)
}

// success answers with a fresh access token carrying a canary.
func (h *harness) success(expiresIn int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := "at." + testauth.Canary(h.t) + h.canary + "." + testauth.Canary(h.t)
		h.addSecret(tok)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": tok, "expires_in": expiresIn, "token_type": "Bearer",
			"scope": h.canary, "not-before-policy": 0,
		})
	}
}

// answer replies with a fixed status, content type and body.
func answer(status int, ctype, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ctype != "" {
			w.Header().Set("Content-Type", ctype)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

func (h *harness) goodClaims() map[string]any {
	now := time.Now().Unix()
	return map[string]any{
		"aud":           []string{h.env[EnvExpectedAudience]},
		"sub":           h.env[EnvExpectedSubject],
		"iss":           "https://issuer.example.com/realms/" + h.canary,
		"exp":           now + 600,
		"iat":           now,
		"nbf":           now,
		"jti":           testauth.Canary(h.t),
		"kubernetes.io": map[string]any{"namespace": h.canary, "pod": map[string]any{"name": h.canary}},
	}
}

// writeAssertion writes an assertion with the given claims, followed by a
// newline, by rename, and returns it (without the newline).
func (h *harness) writeAssertion(claims map[string]any) string {
	h.t.Helper()
	tok := testauth.Assertion(h.t, claims)
	h.addSecret(tok)
	h.writeAssertionRaw(tok + "\n")
	return tok
}

func (h *harness) writeAssertionRaw(content string) {
	h.t.Helper()
	path := h.cfg.Assertion
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		h.t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		h.t.Fatal(err)
	}
}

// recordEarlierSuccess records in squawk's own volume a success a minute ago,
// with no token on disk: a container restarted after startup had passed.
func (h *harness) recordEarlierSuccess() {
	h.t.Helper()
	if err := saveState(h.cfg.StateDir, state{LastSuccess: ms(time.Now().Add(-time.Minute))}); err != nil {
		h.t.Fatal(err)
	}
}

// testPolicy is fast back-off and ticks, a long re-trade floor (so a test
// sees one success unless it lowers Floor), and the real MaxInterval.
func testPolicy() Policy {
	return Policy{
		Fraction: 0.6, Jitter: 0.1, Floor: 10 * time.Second,
		BackoffBase: 20 * time.Millisecond, BackoffCap: 80 * time.Millisecond, BackoffJitter: 0.25,
		Tick: 10 * time.Millisecond, LiveBound: 2 * time.Second,
		BundleWait:     500 * time.Millisecond,
		RequestTimeout: 1 * time.Second,
	}
}

// start writes the start line and runs the loop, as the binary does.
func (h *harness) start(p Policy) {
	h.t.Helper()
	h.run(&Runner{Cfg: h.cfg, Policy: p, Log: h.logger})
}

// run writes the start line through r's logger and runs r until stop.
func (h *harness) run(r *Runner) {
	h.t.Helper()
	h.stop()
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel, h.done = cancel, make(chan struct{})
	h.mu.Lock()
	h.runs++
	h.mu.Unlock()
	r.Log.Start(LastSuccessFromState(h.cfg.StateDir))
	done := h.done
	go func() { r.Run(ctx); close(done) }()
}

// fakeClock is a clock that moves only when advanced. Its After advances it
// by the wait and fires at once, so a loop driven by it runs through
// minutes of its own time in milliseconds, deterministically.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{t: time.Now()} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
	return c.t
}

func (c *fakeClock) After(d time.Duration) <-chan time.Time {
	ch := make(chan time.Time, 1)
	ch <- c.Advance(d)
	return ch
}

func (h *harness) stop() {
	if h.cancel == nil {
		return
	}
	h.cancel()
	select {
	case <-h.done:
	case <-time.After(10 * time.Second):
		h.t.Error("the loop did not stop within 10 s")
	}
	h.cancel = nil
}

func (h *harness) lines() []map[string]any { return testauth.Lines(h.t, h.log.Bytes()) }

func (h *harness) attempts() []map[string]any {
	var out []map[string]any
	for _, m := range h.lines() {
		if m["event"] == "attempt" {
			out = append(out, m)
		}
	}
	return out
}

func waitFor(d time.Duration, cond func() bool) bool {
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if cond() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return cond()
}

// waitAttempts waits for at least n attempt lines and returns them.
func (h *harness) waitAttempts(n int) []map[string]any {
	h.t.Helper()
	h.expect(testauth.AtLeast("attempt", n))
	if !waitFor(10*time.Second, func() bool { return len(h.attempts()) >= n }) {
		h.t.Fatalf("saw %d attempt lines, want at least %d", len(h.attempts()), n)
	}
	return h.attempts()
}

func (h *harness) probe(p Probe) (bool, string) {
	ok, code := Check(p, h.cfg.Paths, testPolicy(), time.Now())
	return ok, code.Code()
}

func ts(t *testing.T, m map[string]any, key string) time.Time {
	t.Helper()
	s, _ := m[key].(string)
	v, err := time.Parse(logline.TimeLayout, s)
	if err != nil {
		t.Fatalf("%s: %v", key, err)
	}
	return v
}

func num(m map[string]any, key string) int {
	f, _ := m[key].(float64)
	return int(f)
}

func want(t *testing.T, what string, got, wantv any) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(wantv) {
		t.Errorf("%s = %v, want %v", what, got, wantv)
	}
}
