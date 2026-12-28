package squawk

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"math"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LagrangePointInc/squawk/internal/logline"
	"github.com/LagrangePointInc/squawk/internal/testauth"
)

// Item 1: the request is exactly the documented one.
func TestRequestShape(t *testing.T) {
	h := newHarness(t)
	tok := h.writeAssertion(h.goodClaims())
	h.start(testPolicy())
	a := h.waitAttempts(1)
	want(t, "outcome", a[0]["outcome"], "success")
	reqs := h.requests()
	if len(reqs) != 1 {
		t.Fatalf("%d requests, want 1", len(reqs))
	}
	r := reqs[0]
	want(t, "method", r.method, http.MethodPost)
	want(t, "path", r.path, "/realms/"+h.canary+"/protocol/openid-connect/token")
	want(t, "query", r.rawQuery, "")
	want(t, "content type", r.header.Get("Content-Type"), "application/x-www-form-urlencoded")
	for _, k := range []string{"Authorization", "Proxy-Authorization", "Cookie"} {
		if _, ok := r.header[k]; ok {
			t.Errorf("request carries a %s header", k)
		}
	}
	var keys []string
	for k, v := range r.form {
		keys = append(keys, k)
		if len(v) != 1 {
			t.Errorf("parameter %s sent %d times", k, len(v))
		}
	}
	sort.Strings(keys)
	want(t, "parameters", strings.Join(keys, ","), "client_assertion,client_assertion_type,grant_type")
	want(t, "grant_type", r.form.Get("grant_type"), "client_credentials")
	want(t, "client_assertion_type", r.form.Get("client_assertion_type"), "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	if r.form.Get("client_assertion") != tok {
		t.Error("client_assertion is not the token on disk")
	}
}

// Item 2: the assertion is read afresh for every request, across a
// kubelet-style swap of the ..data symlink.
func TestAssertionReReadAcrossSymlinkSwap(t *testing.T) {
	h := newHarness(t)
	dir := filepath.Dir(h.cfg.Assertion)
	if err := os.Remove(h.cfg.Assertion); err != nil {
		t.Fatal(err)
	}
	gen := 0
	swap := func(tok string) {
		gen++
		ts := filepath.Join(dir, "..ts_"+strings.Repeat("x", gen))
		if err := os.Mkdir(ts, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ts, "token"), []byte(tok+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		old, _ := os.Readlink(filepath.Join(dir, "..data"))
		if err := os.Symlink(filepath.Base(ts), filepath.Join(dir, "..data_tmp")); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(dir, "..data_tmp"), filepath.Join(dir, "..data")); err != nil {
			t.Fatal(err)
		}
		if old != "" {
			_ = os.RemoveAll(filepath.Join(dir, old))
		}
	}
	tok1 := testauth.Assertion(t, h.goodClaims())
	h.addSecret(tok1)
	swap(tok1)
	if err := os.Symlink("..data/token", h.cfg.Assertion); err != nil {
		t.Fatal(err)
	}
	h.setHandler(h.success(1))
	p := testPolicy()
	p.Floor = 50 * time.Millisecond
	h.start(p)
	h.waitAttempts(1)
	tok2 := testauth.Assertion(t, h.goodClaims())
	h.addSecret(tok2)
	swap(tok2)
	if !waitFor(10*time.Second, func() bool {
		for _, r := range h.requests() {
			if r.form.Get("client_assertion") == tok2 {
				return true
			}
		}
		return false
	}) {
		t.Fatal("the swapped-in assertion was never sent")
	}
	reqs := h.requests()
	if reqs[0].form.Get("client_assertion") != tok1 {
		t.Error("the first request did not carry the first assertion")
	}
	seen2 := false
	for _, r := range reqs {
		switch r.form.Get("client_assertion") {
		case tok2:
			seen2 = true
		case tok1:
			if seen2 {
				t.Error("the old assertion was sent after the new one")
			}
		default:
			t.Error("a request carried an assertion that was never on disk")
		}
	}
}

// Item 3: the trailing newline is trimmed (LF and CRLF).
func TestTrailingNewlineTrimmed(t *testing.T) {
	for _, nl := range []string{"\n", "\r\n", "\n\n"} {
		h := newHarness(t)
		tok := testauth.Assertion(t, h.goodClaims())
		h.addSecret(tok)
		h.writeAssertionRaw(tok + nl)
		h.start(testPolicy())
		h.waitAttempts(1)
		h.stop()
		if got := h.requests()[0].form.Get("client_assertion"); got != tok {
			t.Errorf("newline %q: the sent assertion was not trimmed", nl)
		}
	}
}

// Item 4 (with H1): a failed local check is never sent and the line names
// the check; with no success yet (startup never passed) readiness fails with
// the check's code; an old iat with a current exp is sent.
func TestLocalChecks(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(h *harness, c map[string]any)
		raw    string
		remove bool
		want   string
	}{
		{name: "wrong aud", mutate: func(h *harness, c map[string]any) { c["aud"] = []string{"https://issuer.example.com/realms/other"} }, want: "audience_mismatch"},
		{name: "aud string wrong", mutate: func(h *harness, c map[string]any) { c["aud"] = "https://issuer.example.com/realms/other" }, want: "audience_mismatch"},
		{name: "aud with a second audience", mutate: func(h *harness, c map[string]any) {
			c["aud"] = []string{h.env[EnvExpectedAudience], "https://other.example.com"}
		}, want: "audience_mismatch"},
		{name: "aud missing", mutate: func(h *harness, c map[string]any) { delete(c, "aud") }, want: "audience_mismatch"},
		{name: "wrong sub", mutate: func(h *harness, c map[string]any) { c["sub"] = "system:serviceaccount:other:app" }, want: "subject_mismatch"},
		{name: "sub missing", mutate: func(h *harness, c map[string]any) { delete(c, "sub") }, want: "subject_mismatch"},
		{name: "past exp", mutate: func(h *harness, c map[string]any) { c["exp"] = time.Now().Unix() - 5 }, want: "token_expired"},
		{name: "exp missing", mutate: func(h *harness, c map[string]any) { delete(c, "exp") }, want: "token_unreadable"},
		{name: "not a JWT", raw: "not-a-token\n", want: "token_unreadable"},
		{name: "empty file", raw: "\n", want: "token_unreadable"},
		{name: "no file", remove: true, want: "no_token_file"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			switch {
			case tc.remove:
				_ = os.Remove(h.cfg.Assertion)
			case tc.raw != "":
				h.writeAssertionRaw(tc.raw)
			default:
				c := h.goodClaims()
				tc.mutate(h, c)
				h.writeAssertion(c)
			}
			h.start(testPolicy())
			a := h.waitAttempts(2)
			h.stop()
			if n := len(h.requests()); n != 0 {
				t.Fatalf("%d requests sent, want none", n)
			}
			want(t, "failure_class", a[0]["failure_class"], tc.want)
			if _, ok := a[0]["http_status"]; ok {
				t.Error("http_status on a local check's failure")
			}
			ok, code := h.probe(ProbeReadiness)
			if ok || code != tc.want {
				t.Errorf("readiness = %v %q, want false %q", ok, code, tc.want)
			}
			if _, err := os.Stat(h.cfg.Token); err == nil {
				t.Error("a token file exists")
			}
		})
	}
	t.Run("old iat with current exp is sent (H1)", func(t *testing.T) {
		h := newHarness(t)
		c := h.goodClaims()
		c["iat"] = time.Now().Add(-72 * time.Hour).Unix()
		c["nbf"] = c["iat"]
		tok := h.writeAssertion(c)
		h.start(testPolicy())
		a := h.waitAttempts(1)
		want(t, "outcome", a[0]["outcome"], "success")
		if r := h.requests(); len(r) != 1 || r[0].form.Get("client_assertion") != tok {
			t.Error("the assertion with an old iat was not sent")
		}
	})
}

// Item 5: on success the token file is mode 0600, written by rename over an
// existing target, and the next trade follows the margin rule, with the
// floor holding.
func TestSuccessWrite(t *testing.T) {
	h := newHarness(t)
	if err := os.WriteFile(h.cfg.Token, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(h.cfg.Token, 0o644); err != nil {
		t.Fatal(err)
	}
	// The previous token's expiry is recorded and still ahead, so the target
	// survives the start and the first write has to replace it.
	now := time.Now()
	if err := saveState(h.cfg.StateDir, state{
		LastSuccess: ms(now.Add(-time.Minute)), TokenExpiry: ms(now.Add(time.Hour)), FreshUntil: ms(now.Add(time.Hour - 30*time.Second)),
	}); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(h.cfg.Token)
	if err != nil {
		t.Fatal(err)
	}
	var survived atomic.Bool
	issue := h.success(100)
	h.setHandler(func(w http.ResponseWriter, r *http.Request) {
		// The request comes after the start and before the write.
		if fi, err := os.Stat(h.cfg.Token); err == nil && os.SameFile(before, fi) {
			survived.Store(true)
		}
		issue(w, r)
	})
	h.start(testPolicy())
	a := h.waitAttempts(1)
	want(t, "outcome", a[0]["outcome"], "success")
	want(t, "expires_in", num(a[0], "expires_in"), 100)
	want(t, "http_status", num(a[0], "http_status"), 200)
	if !survived.Load() {
		t.Fatal("the existing token file did not survive the start, so its replacement is not tested")
	}
	fi, err := os.Stat(h.cfg.Token)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 || fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		t.Errorf("token file mode %v, want 0600", fi.Mode())
	}
	if os.SameFile(before, fi) {
		t.Error("the token file was rewritten in place, not replaced by rename")
	}
	data, _ := os.ReadFile(h.cfg.Token)
	if !strings.HasPrefix(string(data), "at.") || bytes.ContainsAny(data, "\r\n") {
		t.Error("token file does not hold exactly the issued token")
	}
	gap := ts(t, a[0], "next_attempt").Sub(ts(t, a[0], "time"))
	if gap < 50*time.Second-time.Second || gap > 70*time.Second+time.Second {
		t.Errorf("next trade in %v, want 50 s to 70 s (0.6 of 100 s, plus or minus 0.1)", gap)
	}
	entries, _ := os.ReadDir(filepath.Dir(h.cfg.Token))
	if len(entries) != 1 {
		t.Errorf("token directory holds %d entries, want 1", len(entries))
	}
}

// A token file left by an earlier run whose expiry squawk did not record is
// removed at start.
func TestUnrecordedTokenRemovedAtStart(t *testing.T) {
	h := newHarness(t)
	if err := os.WriteFile(h.cfg.Token, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	var present atomic.Bool
	present.Store(true)
	issue := h.success(100)
	h.setHandler(func(w http.ResponseWriter, r *http.Request) {
		if _, err := os.Stat(h.cfg.Token); err != nil {
			present.Store(false)
		}
		issue(w, r)
	})
	h.start(testPolicy())
	h.waitAttempts(1)
	if present.Load() {
		t.Error("a token file with no recorded expiry was still there at the first request")
	}
}

func TestFloorHolds(t *testing.T) {
	h := newHarness(t)
	h.setHandler(h.success(1))
	h.start(testPolicy())
	a := h.waitAttempts(1)
	gap := ts(t, a[0], "next_attempt").Sub(ts(t, a[0], "time"))
	// "time" is stamped as the line is written, a little after next_attempt
	// was computed, so the gap reads up to a few milliseconds short.
	if gap < 10*time.Second-50*time.Millisecond || gap > 10*time.Second+2*time.Millisecond {
		t.Errorf("next trade in %v after expires_in 1 s, want the 10 s floor", gap)
	}
}

// Item 5: the write is atomic: a reader reading throughout sees the old
// content or the new, never a mix, a partial file or no file, and sees both;
// every write replaces the target with a new file holding what was written.
func TestTokenWriteIsAtomic(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	a, b := bytes.Repeat([]byte("a"), 256<<10), bytes.Repeat([]byte("b"), 256<<10)
	if err := writeFileAtomic(path, a); err != nil {
		t.Fatal(err)
	}
	var reads atomic.Int64
	var sawA, sawB atomic.Bool
	stop := make(chan struct{})
	bad := make(chan string, 1)
	go func() {
		defer close(bad)
		for {
			got, err := os.ReadFile(path)
			switch {
			case err != nil:
				bad <- "a read found no readable file during the writes"
				return
			case bytes.Equal(got, a):
				sawA.Store(true)
			case bytes.Equal(got, b):
				sawB.Store(true)
			default:
				bad <- "a read saw a partial or mixed file"
				return
			}
			reads.Add(1)
			select {
			case <-stop:
				return
			default:
			}
		}
	}()
	if !waitFor(5*time.Second, func() bool { return reads.Load() > 0 }) {
		t.Fatal("the reader never read")
	}
	prev, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200; i++ {
		data := a
		if i%2 == 0 {
			data = b
		}
		n := reads.Load()
		if err := writeFileAtomic(path, data); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if os.SameFile(prev, fi) {
			t.Fatalf("write %d did not replace the target: it is the same file", i)
		}
		prev = fi
		if got, _ := os.ReadFile(path); !bytes.Equal(got, data) {
			t.Fatalf("after write %d the target does not hold what was written", i)
		}
		if !waitFor(5*time.Second, func() bool { return reads.Load() > n }) {
			t.Fatalf("the reader stopped reading at write %d", i)
		}
	}
	close(stop)
	if msg, ok := <-bad; ok {
		t.Fatal(msg)
	}
	if !sawA.Load() || !sawB.Load() {
		t.Errorf("the reader saw a: %v, b: %v; want both", sawA.Load(), sawB.Load())
	}
	if n := reads.Load(); n < 200 {
		t.Errorf("%d reads during 200 writes", n)
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Errorf("%d entries after the writes, want 1", len(entries))
	}
}

// Item 6: error answers yield the status and a listed code or "other" only.
func TestErrorAnswers(t *testing.T) {
	cases := []struct {
		name         string
		status       int
		ctype, body  string
		class, oauth string
		wantStatus   int
	}{
		{"400 invalid_client with error_description", 400, "application/json", `{"error":"invalid_client","error_description":"CANARY"}`, "http_error", "invalid_client", 400},
		{"400 unlisted code", 400, "application/json", `{"error":"CANARY"}`, "http_error", "other", 400},
		{"400 invalid_grant", 400, "application/json", `{"error":"invalid_grant","error_description":"CANARY","error_uri":"https://CANARY.example.com"}`, "http_error", "invalid_grant", 400},
		{"401", 401, "application/json", `{"error":"unauthorized_client","error_description":"CANARY"}`, "http_error", "unauthorized_client", 401},
		{"403 empty", 403, "", ``, "http_error", "other", 403},
		{"500 server_error", 500, "application/json", `{"error":"server_error","error_description":"CANARY"}`, "http_error", "server_error", 500},
		{"502 HTML", 502, "text/html", `<html><body>Bad gateway CANARY</body></html>`, "http_error", "other", 502},
		{"503 temporarily_unavailable", 503, "application/json", `{"error":"temporarily_unavailable"}`, "http_error", "temporarily_unavailable", 503},
		{"200 unparsable", 200, "application/json", `{"access_token": CANARY`, "bad_response", "", 200},
		{"200 without token", 200, "application/json", `{"token_type":"Bearer","expires_in":300,"scope":"CANARY"}`, "bad_response", "", 200},
		{"200 without expires_in", 200, "application/json", `{"access_token":"CANARY"}`, "bad_response", "", 200},
		{"200 expires_in zero", 200, "application/json", `{"access_token":"CANARY","expires_in":0}`, "bad_response", "", 200},
		{"200 token with a space", 200, "application/json", `{"access_token":"CANARY CANARY","expires_in":300}`, "bad_response", "", 200},
		{"201", 201, "application/json", `{"access_token":"CANARY","expires_in":300}`, "http_error", "other", 201},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.setHandler(answer(tc.status, tc.ctype, strings.ReplaceAll(tc.body, "CANARY", h.canary)))
			h.recordEarlierSuccess()
			h.start(testPolicy())
			a := h.waitAttempts(1)[0]
			h.stop()
			want(t, "failure_class", a["failure_class"], tc.class)
			want(t, "http_status", num(a, "http_status"), tc.wantStatus)
			got, _ := a["oauth_error"].(string)
			want(t, "oauth_error", got, tc.oauth)
			if _, err := os.Stat(h.cfg.Token); err == nil {
				t.Error("a token file exists after a failed trade")
			}
			if ok, code := h.probe(ProbeReadiness); !ok || code != "" {
				t.Errorf("readiness = %v %q after a failed trade, want pass (H8, H14)", ok, code)
			}
		})
	}
}

// A redirect is not followed: the assertion goes to the endpoint only.
func TestRedirectNotFollowed(t *testing.T) {
	h := newHarness(t)
	var other atomic.Int32
	osrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { other.Add(1) }))
	osrv.TLS = &tls.Config{Certificates: []tls.Certificate{h.auth.ServerCert(t)}}
	osrv.StartTLS()
	defer osrv.Close()
	h.setHandler(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, osrv.URL+"/"+h.canary, http.StatusTemporaryRedirect)
	})
	h.start(testPolicy())
	a := h.waitAttempts(1)[0]
	h.stop()
	want(t, "failure_class", a["failure_class"], "http_error")
	want(t, "http_status", num(a, "http_status"), 307)
	if other.Load() != 0 {
		t.Error("the redirect was followed")
	}
}

// Item 7: transport failures, each by its class.
func TestTransportFailures(t *testing.T) {
	run := func(t *testing.T, h *harness, endpoint string, wantClass string) {
		t.Helper()
		h.cfg.TokenEndpoint = endpoint
		h.addSecret(endpoint)
		h.recordEarlierSuccess()
		h.start(testPolicy())
		a := h.waitAttempts(1)[0]
		h.stop()
		want(t, "failure_class", a["failure_class"], wantClass)
		if _, ok := a["http_status"]; ok {
			t.Error("http_status on a transport failure")
		}
		if ok, code := h.probe(ProbeReadiness); !ok || code != "" {
			t.Errorf("readiness = %v %q after a transport failure, want pass (H8, H14)", ok, code)
		}
	}
	path := func(h *harness) string { return "/realms/" + h.canary + "/protocol/openid-connect/token" }

	t.Run("refused", func(t *testing.T) {
		h := newHarness(t)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		run(t, h, "https://"+addr+path(h), "connect")
	})
	t.Run("slow", func(t *testing.T) {
		h := newHarness(t)
		h.setHandler(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(3 * time.Second):
			}
		})
		run(t, h, h.srv.URL+path(h), "timeout")
	})
	t.Run("hung", func(t *testing.T) {
		h := newHarness(t)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close() // held open, never answered
			}
		}()
		run(t, h, "https://"+ln.Addr().String()+path(h), "timeout")
	})
	tlsCase := func(name string, cert func(h *harness) tls.Certificate, host string) {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			srv := httptest.NewUnstartedServer(http.HandlerFunc(h.serve))
			srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert(h)}}
			srv.StartTLS()
			defer srv.Close()
			u := srv.URL
			if host != "" {
				u = strings.Replace(u, "127.0.0.1", host, 1)
			}
			run(t, h, u+path(h), "tls")
			if n := len(h.requests()); n != 0 {
				t.Errorf("%d requests reached a server that failed verification", n)
			}
		})
	}
	tlsCase("self-signed certificate", func(h *harness) tls.Certificate { return testauth.SelfSigned(t) }, "")
	tlsCase("certificate outside the mounted chain", func(h *harness) tls.Certificate {
		return testauth.NewAuthority(t).ServerCert(t, "localhost")
	}, "")
	tlsCase("certificate for another name", func(h *harness) tls.Certificate {
		return h.auth.NamedCert(t, "other.example.com")
	}, "localhost")
	t.Run("dns", func(t *testing.T) {
		h := newHarness(t)
		run(t, h, "https://squawk-unresolvable.test"+path(h), "dns")
	})
}

// The client trusts the mounted bundle only, uses no proxy and follows no
// redirect.
func TestClientConfiguration(t *testing.T) {
	h := newHarness(t)
	c := newHTTPClient(h.cfg.RootCAs, time.Second)
	tr := c.Transport.(*http.Transport)
	if tr.Proxy != nil {
		t.Error("the transport has a proxy function")
	}
	if tr.TLSClientConfig.RootCAs != h.cfg.RootCAs {
		t.Error("the transport's roots are not the mounted bundle's pool")
	}
	if tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Error("the lowest TLS version is not set to 1.2")
	}
	if !tr.DisableKeepAlives {
		t.Error("connections are kept alive")
	}
	if c.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Error("redirects are followed")
	}
}

// Item 8: back-off grows by doubling with jitter to its cap.
func TestBackoffProgressionAndCap(t *testing.T) {
	p := testPolicy()
	for n := 0; n < 12; n++ {
		base := p.BackoffBase << n
		if base > p.BackoffCap || n > 8 {
			base = p.BackoffCap
		}
		lo, hi := time.Duration(float64(base)*0.75), time.Duration(float64(base)*1.25)
		for _, r := range []float64{0, 0.25, 0.5, 0.999999} {
			if d := p.afterFailure(n, r); d < lo || d > hi {
				t.Errorf("afterFailure(%d, %v) = %v, want %v to %v", n, r, d, lo, hi)
			}
		}
	}
	// The wait is counted from the attempt's end as the runner read it (its
	// Now seam: the last time read before the attempt's line), not from the
	// line's time, which follows the attempt's fsync'd writes; with a slow
	// state write those writes would spend the tolerance (F5).
	for _, slow := range []time.Duration{0, 30 * time.Millisecond} {
		t.Run(fmt.Sprintf("state write %v", slow), func(t *testing.T) {
			h := newHarness(t)
			h.setHandler(answer(500, "application/json", `{"error":"server_error"}`))
			var mu sync.Mutex
			var last time.Time
			var ends []time.Time
			w := writerFunc(func(b []byte) (int, error) {
				mu.Lock()
				if bytes.Contains(b, []byte(`"event":"attempt"`)) {
					ends = append(ends, last)
				}
				mu.Unlock()
				return h.log.Write(b)
			})
			h.run(&Runner{Cfg: h.cfg, Policy: p, Log: logline.New(w, time.Now),
				Now: func() time.Time {
					t := time.Now()
					mu.Lock()
					last = t
					mu.Unlock()
					return t
				},
				saveFn: func(dir string, s state) error {
					time.Sleep(slow)
					return saveState(dir, s)
				}})
			a := h.waitAttempts(8)
			h.stop()
			mu.Lock()
			e := append([]time.Time(nil), ends...)
			mu.Unlock()
			for i, m := range a[:8] {
				want(t, "retry_count", num(m, "retry_count"), i)
				base := p.BackoffBase << i
				if base > p.BackoffCap {
					base = p.BackoffCap
				}
				gap := ts(t, m, "next_attempt").Sub(e[i])
				lo, hi := time.Duration(float64(base)*0.75)-15*time.Millisecond, time.Duration(float64(base)*1.25)+2*time.Millisecond
				if gap < lo || gap > hi {
					t.Errorf("attempt %d: next in %v, want %v to %v", i, gap, lo, hi)
				}
			}
		})
	}
}

// writerFunc is an io.Writer from a function.
type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }

// Item 9: during an outage the token stays until its expiry, then is removed.
func TestOutageKeepsTokenUntilExpiry(t *testing.T) {
	h := newHarness(t)
	var calls atomic.Int32
	var issued, last, started atomic.Int64
	h.setHandler(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			// The token's own expiry is counted from when the endpoint
			// issues it; squawk counts it from the attempt's start, which is
			// no later: the last time the runner read before its first read.
			issued.Store(time.Now().UnixNano())
			h.success(2)(w, r)
			return
		}
		answer(503, "text/html", "<html>"+h.canary+"</html>")(w, r)
	})
	p := testPolicy()
	p.Floor = 100 * time.Millisecond
	p.BackoffBase, p.BackoffCap = 50*time.Millisecond, 100*time.Millisecond
	// A time read before the loop starts is not the attempt's start: the
	// gap between them is widened here, and the bound below is taken from
	// the start the runner itself read (its Now seam), not from this.
	sent := time.Now()
	time.Sleep(300 * time.Millisecond)
	h.run(&Runner{Cfg: h.cfg, Policy: p, Log: h.logger, Now: func() time.Time {
		t := time.Now()
		last.Store(t.UnixNano())
		return t
	}, readFn: func(cfg *Config, now time.Time) (string, logline.FailureClass) {
		started.CompareAndSwap(0, last.Load())
		return readAssertion(cfg, now)
	}})
	a := h.waitAttempts(1)
	want(t, "outcome", a[0]["outcome"], "success")
	start := time.Unix(0, started.Load())
	if start.Sub(sent) < 300*time.Millisecond {
		t.Fatalf("the attempt started %v after the time read before the loop, want at least 300ms", start.Sub(sent))
	}
	expiry := time.Unix(0, issued.Load()).Add(2 * time.Second)
	earliest := start.Add(2 * time.Second)
	for time.Until(earliest) > 300*time.Millisecond {
		if _, err := os.Stat(h.cfg.Token); err != nil {
			t.Fatal("the token was removed before its expiry")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !waitFor(5*time.Second, func() bool {
		for _, m := range h.lines() {
			if m["event"] == "token_removed" {
				return true
			}
		}
		return false
	}) {
		t.Fatal("no token_removed line")
	}
	if _, err := os.Stat(h.cfg.Token); err == nil {
		t.Error("the token file still exists after its expiry")
	}
	for _, m := range h.lines() {
		if m["event"] == "token_removed" {
			at := ts(t, m, "time")
			if at.Before(earliest.Add(-2 * time.Millisecond)) {
				t.Errorf("removed at %v, before its life counted from the attempt's start %v", at, earliest)
			}
			if late := at.Sub(expiry); late > p.Tick+500*time.Millisecond {
				t.Errorf("removed %v after the token's own expiry", late)
			}
			want(t, "last_success", m["last_success"], a[0]["last_success"])
		}
	}
	failures := 0
	for _, m := range h.attempts() {
		if m["outcome"] == "failure" {
			failures++
		}
	}
	if failures < 2 {
		t.Errorf("%d failed attempts during the outage, want several", failures)
	}
	if ok, _ := h.probe(ProbeReadiness); !ok {
		t.Error("readiness fell when the token was removed during an outage (H8)")
	}
	// The token is gone but the pod's success is recorded: a squawk
	// restarted now is not held at startup (H8), and readiness has not
	// fallen (H8, H14); the loss shows in the lines above.
	if ok, code := h.probe(ProbeStartup); !ok || code != "" {
		t.Errorf("startup = %v %q with a recorded success and no token, want pass", ok, code)
	}
}

// Item 9: a removal at expiry that fails is not reported as done; the expiry
// stays pending and the removal is tried again until the file is gone.
func TestOutageRemovalRetriedUntilDone(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("skipped as root: a read-only directory does not stop root removing")
	}
	h := newHarness(t)
	var calls atomic.Int32
	h.setHandler(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			h.success(2)(w, r)
			return
		}
		answer(503, "text/html", "<html>"+h.canary+"</html>")(w, r)
	})
	p := testPolicy()
	p.Floor = 100 * time.Millisecond
	p.BackoffBase, p.BackoffCap = 50*time.Millisecond, 100*time.Millisecond
	h.start(p)
	a := h.waitAttempts(1)
	want(t, "outcome", a[0]["outcome"], "success")
	expiry := ts(t, a[0], "time").Add(2 * time.Second)
	dir := filepath.Dir(h.cfg.Token)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	removed := func() int {
		n := 0
		for _, m := range h.lines() {
			if m["event"] == "token_removed" {
				n++
			}
		}
		return n
	}
	// Well past the expiry, with the loop ticking every 10 ms, the removal
	// has failed many times.
	time.Sleep(time.Until(expiry) + 500*time.Millisecond)
	h.waitAttempts(len(h.attempts()) + 1) // attempts go on after the expiry, however slow the machine
	if n := removed(); n != 0 {
		t.Errorf("%d token_removed lines while the token file could not be removed", n)
	}
	if _, err := os.Stat(h.cfg.Token); err != nil {
		t.Fatal("the token file is gone though its directory is read-only")
	}
	if st, _ := loadState(h.cfg.StateDir); st.TokenExpiry == 0 {
		t.Error("the expiry is no longer pending after a failed removal")
	}
	// The expired token on disk is not current; startup passes on the pod's
	// recorded success alone (H8).
	if st, _ := loadState(h.cfg.StateDir); currentWithMargin(h.cfg.Paths, st, time.Now()) {
		t.Error("an expired token on disk counts as current")
	}
	if ok, code := h.probe(ProbeStartup); !ok || code != "" {
		t.Errorf("startup = %v %q with a recorded success, want pass", ok, code)
	}
	restored := time.Now()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if !waitFor(5*time.Second, func() bool { return removed() == 1 }) {
		t.Fatal("no token_removed line after the directory became writable")
	}
	if _, err := os.Stat(h.cfg.Token); err == nil {
		t.Error("the token file still exists after token_removed")
	}
	time.Sleep(200 * time.Millisecond)
	if n := removed(); n != 1 {
		t.Errorf("%d token_removed lines, want 1", n)
	}
	for _, m := range h.lines() {
		if m["event"] == "token_removed" {
			if at := ts(t, m, "time"); at.Before(restored.Add(-2 * time.Millisecond)) {
				t.Errorf("token_removed at %v, before the removal could succeed at %v", at, restored)
			}
			want(t, "last_success", m["last_success"], a[0]["last_success"])
		}
	}
	if st, _ := loadState(h.cfg.StateDir); st.TokenExpiry != 0 {
		t.Error("the expiry is still pending after the removal")
	}
	if ok, _ := h.probe(ProbeReadiness); !ok {
		t.Error("readiness fell when the token was removed during an outage (H8)")
	}
}

// Item 10 (H8): the probes.
func TestProbes(t *testing.T) {
	h := newHarness(t)
	for _, p := range []Probe{ProbeStartup, ProbeReadiness, ProbeLiveness} {
		if ok, _ := h.probe(p); ok {
			t.Errorf("probe %d passes before squawk ran", p)
		}
	}
	h.start(testPolicy())
	h.waitAttempts(1)
	for _, p := range []Probe{ProbeStartup, ProbeReadiness, ProbeLiveness} {
		if ok, code := h.probe(p); !ok || code != "" {
			t.Errorf("probe %d = %v %q after a success, want pass", p, ok, code)
		}
	}
	// The endpoint fails: readiness and liveness hold (H8).
	h.setHandler(answer(500, "text/html", h.canary))
	h.writeAssertion(h.goodClaims())
	h.stop()
	p := testPolicy()
	p.Floor = 10 * time.Millisecond
	h.start(p)
	waitFor(5*time.Second, func() bool { a := h.attempts(); return a[len(a)-1]["failure_class"] == "http_error" })
	if ok, _ := h.probe(ProbeReadiness); !ok {
		t.Error("readiness fell on a failed trade (H8)")
	}
	if ok, _ := h.probe(ProbeLiveness); !ok {
		t.Error("liveness fell on a failed trade")
	}
	// A local check fails: readiness does not fall (H8, H14); the line
	// names the check.
	c := h.goodClaims()
	c["aud"] = "https://issuer.example.com/realms/other"
	h.writeAssertion(c)
	waitFor(5*time.Second, func() bool { a := h.attempts(); return a[len(a)-1]["failure_class"] == "audience_mismatch" })
	if ok, code := h.probe(ProbeReadiness); !ok || code != "" {
		t.Errorf("readiness = %v %q with a wrong audience, want pass", ok, code)
	}
	// Recovered.
	h.setHandler(h.success(300))
	h.writeAssertion(h.goodClaims())
	waitFor(5*time.Second, func() bool { a := h.attempts(); return a[len(a)-1]["outcome"] == "success" })
	if ok, _ := h.probe(ProbeReadiness); !ok {
		t.Error("readiness did not recover")
	}
	// The loop stops: liveness fails once the bound has passed.
	h.stop()
	pol := testPolicy()
	if ok, _ := Check(ProbeLiveness, h.cfg.Paths, pol, time.Now()); !ok {
		t.Error("liveness failed within the bound")
	}
	stalled, _ := loadState(h.cfg.StateDir)
	stalled.LastTick.MS -= pol.LiveBound.Milliseconds() + 1000
	if err := saveState(h.cfg.StateDir, stalled); err != nil {
		t.Fatal(err)
	}
	if ok, _ := h.probe(ProbeLiveness); ok {
		t.Error("liveness passes with the loop stalled past the bound")
	}
	// With no success recorded, startup fails once less than the margin is
	// left (TestStartupProbe holds the exact cases).
	st, _ := loadState(h.cfg.StateDir)
	st.LastSuccess = 0
	if err := saveState(h.cfg.StateDir, st); err != nil {
		t.Fatal(err)
	}
	if ok, _ := Check(ProbeStartup, h.cfg.Paths, pol, fromMS(st.FreshUntil)); !ok {
		t.Error("startup fails with exactly the margin left")
	}
	if ok, _ := Check(ProbeStartup, h.cfg.Paths, pol, fromMS(st.FreshUntil).Add(time.Millisecond)); ok {
		t.Error("startup passes with less than the margin left")
	}
}

// Item 10: liveness holds while a request hangs (it never depends on the
// endpoint): the request is shown in flight at every sample, and the attempt
// then ends as a timeout.
func TestLivenessHoldsWhileEndpointHangs(t *testing.T) {
	h := newHarness(t)
	entered := make(chan time.Time, 8)
	var inFlight atomic.Int32
	h.setHandler(func(w http.ResponseWriter, r *http.Request) {
		inFlight.Add(1)
		defer inFlight.Add(-1)
		select {
		case entered <- time.Now():
		default:
		}
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	})
	p := testPolicy()
	p.RequestTimeout = 1500 * time.Millisecond
	h.start(p)
	var held time.Time
	select {
	case held = <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no request reached the endpoint")
	}
	samples := 0
	for time.Since(held) < 1200*time.Millisecond {
		if inFlight.Load() != 1 {
			t.Fatalf("the request was not in flight at sample %d", samples)
		}
		if ok, _ := Check(ProbeLiveness, h.cfg.Paths, p, time.Now()); !ok {
			t.Fatal("liveness failed while the endpoint hung")
		}
		samples++
		time.Sleep(50 * time.Millisecond)
	}
	if samples < 10 {
		t.Errorf("%d liveness samples while the request was held, want at least 10", samples)
	}
	a := h.waitAttempts(1)[0]
	want(t, "failure_class", a["failure_class"], "timeout")
	if _, ok := a["http_status"]; ok {
		t.Error("http_status on a timed-out request")
	}
	if took := ts(t, a, "time").Sub(held); took < p.RequestTimeout-100*time.Millisecond {
		t.Errorf("the timeout was logged %v after the request began, want about %v", took, p.RequestTimeout)
	}
	if ok, _ := Check(ProbeLiveness, h.cfg.Paths, p, time.Now()); !ok {
		t.Error("liveness failed after the timeout")
	}
}

// Item 12: a stop leaves no partial file and writes the stop line last.
func TestStopLeavesNoPartialFile(t *testing.T) {
	h := newHarness(t)
	p := testPolicy()
	p.Fraction, p.Jitter, p.Floor = 0.0001, 0, time.Millisecond
	h.start(p)
	h.waitAttempts(20)
	h.stop()
	l := h.lines()
	want(t, "last line", l[len(l)-1]["event"], "stop")
	entries, _ := os.ReadDir(filepath.Dir(h.cfg.Token))
	if len(entries) != 1 || entries[0].Name() != filepath.Base(h.cfg.Token) {
		t.Errorf("token directory after stop holds %d entries, want the token file only", len(entries))
	}
	data, _ := os.ReadFile(h.cfg.Token)
	issued := false
	for _, s := range h.allSecrets() {
		if s == string(data) {
			issued = true
		}
	}
	if !issued {
		t.Error("the token file does not hold a whole issued token")
	}
}

// Item 13: nothing but the token file is ever written to the token volume,
// watched through a phase of successful trades (an issued token on disk) and
// a phase of failed ones.
func TestTokenVolumeHoldsOnlyTheToken(t *testing.T) {
	h := newHarness(t)
	dir := filepath.Dir(h.cfg.Token)
	stale := filepath.Join(dir, tempPrefix+"stale")
	if err := os.WriteFile(stale, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	seen := map[string]bool{}
	var scans atomic.Int64
	stop, watch := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(watch)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if entries, err := os.ReadDir(dir); err == nil {
				mu.Lock()
				for _, e := range entries {
					seen[e.Name()] = true
				}
				mu.Unlock()
				scans.Add(1)
			}
			time.Sleep(time.Millisecond)
		}
	}()
	var outage atomic.Bool
	h.setHandler(func(w http.ResponseWriter, r *http.Request) {
		if outage.Load() {
			answer(500, "", "")(w, r)
			return
		}
		h.success(300)(w, r)
	})
	count := func(from int, outcome string) int {
		n := 0
		for _, m := range h.attempts()[from:] {
			if m["outcome"] == outcome {
				n++
			}
		}
		return n
	}
	p := testPolicy()
	p.Fraction, p.Jitter, p.Floor = 0.0001, 0, 5*time.Millisecond
	h.start(p)
	if !waitFor(5*time.Second, func() bool { return count(0, "success") >= 3 }) {
		t.Fatal("fewer than 3 successful attempts")
	}
	issued := func() bool {
		data, err := os.ReadFile(h.cfg.Token)
		if err != nil {
			return false
		}
		for _, s := range h.allSecrets() {
			if strings.HasPrefix(s, "at.") && s == string(data) {
				return true
			}
		}
		return false
	}
	if !issued() {
		t.Fatal("no issued token on disk after the successful attempts")
	}
	successScans := scans.Load()
	if successScans == 0 {
		t.Fatal("the watcher did not scan the volume during the successful attempts")
	}
	outage.Store(true)
	from := len(h.attempts())
	if !waitFor(5*time.Second, func() bool { return count(from, "failure") >= 3 }) {
		t.Fatal("fewer than 3 failed attempts during the outage")
	}
	if scans.Load() <= successScans {
		t.Error("the watcher did not scan the volume during the outage")
	}
	close(stop)
	<-watch
	h.stop()
	mu.Lock()
	defer mu.Unlock()
	if !seen["token"] {
		t.Error("the watcher never saw the token file")
	}
	for name := range seen {
		if name != "token" && name != filepath.Base(stale) && !strings.HasPrefix(name, tempPrefix) {
			t.Errorf("token directory held %q", name)
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 || entries[0].Name() != "token" {
		t.Errorf("token directory holds %d entries after the run, want the token file only", len(entries))
	}
	if !issued() {
		t.Error("the token file does not hold an issued token after the outage")
	}
	if _, err := os.Stat(filepath.Join(h.cfg.StateDir, stateFile)); err != nil {
		t.Error("the loop's state is not in squawk's own volume")
	}
}

// Items 14 and 16 (H9, H15): the start line carries both versions and last_success,
// which survives a restart.
func TestStartLineAndLastSuccessAcrossRestart(t *testing.T) {
	h := newHarness(t)
	h.start(testPolicy())
	a := h.waitAttempts(1)
	h.stop()
	l := h.lines()
	want(t, "first event", l[0]["event"], "start")
	want(t, "squawk_version", l[0]["squawk_version"], logline.SquawkVersion)
	want(t, "contract_version", l[0]["contract_version"], "1.1")
	want(t, "first last_success", l[0]["last_success"], 0)
	if v, _ := a[0]["last_success"].(float64); v <= 0 {
		t.Fatalf("last_success after a success = %v, want the trade's Unix second", a[0]["last_success"])
	}
	h.start(testPolicy())
	waitFor(5*time.Second, func() bool {
		n := 0
		for _, m := range h.lines() {
			if m["event"] == "start" {
				n++
			}
		}
		return n == 2
	})
	h.stop()
	starts := 0
	for _, m := range h.lines() {
		if m["event"] == "start" {
			starts++
			if starts == 2 {
				want(t, "last_success after restart", m["last_success"], a[0]["last_success"])
			}
		}
	}
	if starts != 2 {
		t.Fatalf("%d start lines, want 2", starts)
	}
}

// Item 15 (H9): every line kind appears with exactly its fields (CheckLines runs at
// every harness's end; this test makes each kind appear).
func TestEveryLineKind(t *testing.T) {
	h := newHarness(t)
	var calls atomic.Int32
	h.setHandler(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		switch {
		case n == 1:
			h.success(1)(w, r)
		case n == 2:
			answer(400, "application/json", `{"error":"invalid_grant"}`)(w, r)
		default:
			w.WriteHeader(500)
		}
	})
	p := testPolicy()
	p.Floor = 50 * time.Millisecond
	h.start(p)
	waitFor(5*time.Second, func() bool {
		for _, m := range h.lines() {
			if m["event"] == "token_removed" {
				return true
			}
		}
		return false
	})
	_ = os.Remove(h.cfg.Assertion)
	waitFor(5*time.Second, func() bool { a := h.attempts(); return a[len(a)-1]["failure_class"] == "no_token_file" })
	h.stop()
	h.logger.ConfigRefused(logline.ConfigExpectedSubject)
	kinds := map[string]bool{}
	for _, m := range h.lines() {
		k, _ := m["event"].(string)
		if k == "attempt" {
			k += "/" + m["outcome"].(string)
			if fc, ok := m["failure_class"].(string); ok {
				k += "/" + fc
			}
		}
		kinds[k] = true
	}
	for _, k := range []string{"start", "config_refused", "attempt/success", "attempt/failure/http_error", "attempt/failure/no_token_file", "token_removed", "stop"} {
		if !kinds[k] {
			t.Errorf("no %s line", k)
		}
	}
}

// Item 8 (H6, H7): no interval between attempts exceeds five minutes, jitter included.
func TestNoIntervalOverFiveMinutes(t *testing.T) {
	p := DefaultPolicy
	if mw := p.maxWait(); mw+p.RequestTimeout+scheduleSlack != MaxInterval || mw <= 0 {
		t.Fatalf("maxWait %v with request bound %v leaves no room within %v", mw, p.RequestTimeout, MaxInterval)
	}
	rng := mrand.New(mrand.NewPCG(1, 2))
	start := time.Now()
	for i := 0; i < 200000; i++ {
		r := rng.Float64()
		life := time.Duration(rng.Int64N(int64(48 * time.Hour)))
		if d := p.afterSuccess(life, r); d > p.maxWait() || d < p.Floor {
			t.Fatalf("afterSuccess(%v, %v) = %v", life, r, d)
		}
		if d := p.afterFailure(rng.IntN(1000), r); d > p.maxWait() || d < 0 {
			t.Fatalf("afterFailure = %v", d)
		}
		// Whatever the request took (up to its bound), the next attempt
		// after a failure starts no later than maxWait after this one started.
		end := start.Add(time.Duration(rng.Int64N(int64(p.RequestTimeout) + 1)))
		d := time.Duration(rng.Int64N(int64(48 * time.Hour)))
		if next := p.nextAttempt(start, end, d, r); next.Sub(start) > p.maxWait() || next.Before(end) {
			t.Fatalf("nextAttempt after %v, wait %v, r %v: %v after the start", end.Sub(start), d, r, next.Sub(start))
		}
	}
	for _, r := range []float64{0, 0.5, math.Nextafter(1, 0)} {
		if d := p.afterSuccess(24*time.Hour, r); d != p.maxWait() {
			t.Errorf("afterSuccess(24h, %v) = %v, want the ceiling %v", r, d, p.maxWait())
		}
		if d := p.afterFailure(1<<20, r); d > p.maxWait() {
			t.Errorf("afterFailure(huge, %v) = %v", r, d)
		}
	}
	// H6's rule at the boundaries: E - M below the floor (the floor
	// prevails); E - M inside the band; the ceiling.
	for _, c := range []struct {
		e    time.Duration
		r    float64
		want time.Duration
	}{
		{1 * time.Second, 0.5, 10 * time.Second},
		{30 * time.Second, 0.9, 10 * time.Second},
		{40 * time.Second, 0, 10 * time.Second},
		{60 * time.Second, 0.999, 30 * time.Second},
		{100 * time.Second, 0, 50 * time.Second},
		{100 * time.Second, 0.999, 69980 * time.Millisecond},
		{150 * time.Second, 0.999, 104970 * time.Millisecond},
		{375 * time.Second, 0, 187500 * time.Millisecond},
		{500 * time.Second, 0.999, 260 * time.Second},
	} {
		if d := p.afterSuccess(c.e, c.r); d < c.want-time.Microsecond || d > c.want+time.Microsecond {
			t.Errorf("afterSuccess(%v, %v) = %v, want %v", c.e, c.r, d, c.want)
		}
	}
	for _, c := range []struct{ e, m time.Duration }{
		{30 * time.Second, 30 * time.Second}, {150 * time.Second, 30 * time.Second},
		{300 * time.Second, 60 * time.Second}, {600 * time.Second, 120 * time.Second},
	} {
		if m := Margin(c.e); m != c.m {
			t.Errorf("Margin(%v) = %v, want %v", c.e, m, c.m)
		}
	}
	h := newHarness(t)
	h.setHandler(h.success(86400))
	h.start(testPolicy())
	a := h.waitAttempts(1)
	if gap := ts(t, a[0], "next_attempt").Sub(ts(t, a[0], "time")); gap > MaxInterval {
		t.Errorf("next trade in %v after expires_in one day", gap)
	}
}

// Item 8 (H6, H7) through the loop: consecutive attempts, each against an endpoint that
// takes the whole request bound to answer, start and log no more than five
// minutes apart, at the jitter's extremes, both after long-lived successes
// and at the back-off cap. The loop runs on a fake clock with the binary's
// own policy, so the intervals are the real ones.
func TestConsecutiveAttemptsWithinFiveMinutes(t *testing.T) {
	cases := []struct {
		name    string
		success bool
		r       float64
		n       int
	}{
		{"long-lived successes, jitter low", true, 0, 6},
		{"long-lived successes, jitter high", true, math.Nextafter(1, 0), 6},
		{"failures at the cap, jitter low", false, 0, 14},
		{"failures at the cap, jitter high", false, math.Nextafter(1, 0), 14},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			c := h.goodClaims()
			c["exp"] = time.Now().Add(48 * time.Hour).Unix()
			h.writeAssertion(c)
			clock := newFakeClock()
			p := DefaultPolicy
			var mu sync.Mutex
			var starts []time.Time
			h.setHandler(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				starts = append(starts, clock.Now())
				mu.Unlock()
				clock.Advance(p.RequestTimeout) // the endpoint answers at the request bound
				if tc.success {
					h.success(86400)(w, r)
				} else {
					answer(500, "application/json", `{"error":"server_error"}`)(w, r)
				}
			})
			h.run(&Runner{
				Cfg: h.cfg, Policy: p, Log: logline.New(h.log, clock.Now),
				Now: clock.Now, After: clock.After, Rand: func() float64 { return tc.r },
			})
			a := h.waitAttempts(tc.n)
			h.stop()
			a = a[:tc.n]
			mu.Lock()
			s := append([]time.Time(nil), starts...)
			mu.Unlock()
			if len(s) < tc.n {
				t.Fatalf("%d requests for %d attempts", len(s), tc.n)
			}
			wantOutcome := "failure"
			if tc.success {
				wantOutcome = "success"
			}
			for i, m := range a {
				want(t, "outcome", m["outcome"], wantOutcome)
				// The line's time is in milliseconds, so it reads up to 1 ms short.
				if took := ts(t, m, "time").Sub(s[i]); took < p.RequestTimeout-time.Millisecond {
					t.Errorf("attempt %d logged %v after its request began, want the request bound %v", i, took, p.RequestTimeout)
				}
			}
			if !tc.success && num(a[tc.n-1], "retry_count") < 9 {
				t.Fatalf("retry_count %d: the back-off cap was not reached", num(a[tc.n-1], "retry_count"))
			}
			for i := 1; i < tc.n; i++ {
				if d := s[i].Sub(s[i-1]); d > MaxInterval {
					t.Errorf("attempts %d and %d started %v apart", i-1, i, d)
				}
				if d := ts(t, a[i], "time").Sub(ts(t, a[i-1], "time")); d > MaxInterval {
					t.Errorf("attempt lines %d and %d are %v apart", i-1, i, d)
				}
			}
		})
	}
}

// The configuration: each missing or malformed value refuses the start and
// is named by its item only.
func TestConfigRefused(t *testing.T) {
	h := newHarness(t)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: randomBytes(t, 32)})
	write := func(name string, data []byte) string {
		p := filepath.Join(h.dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := []struct {
		name, key, value, item string
	}{
		{"endpoint missing", EnvTokenEndpoint, "", "token_endpoint"},
		{"endpoint plain http", EnvTokenEndpoint, "http://127.0.0.1:8080/realms/" + h.canary, "token_endpoint"},
		{"endpoint no host", EnvTokenEndpoint, "https:///realms/x", "token_endpoint"},
		{"endpoint user info", EnvTokenEndpoint, "https://" + h.canary + "@127.0.0.1/token", "token_endpoint"},
		{"endpoint fragment", EnvTokenEndpoint, "https://127.0.0.1/token#" + h.canary, "token_endpoint"},
		{"endpoint space", EnvTokenEndpoint, "https://127.0.0.1/a b", "token_endpoint"},
		{"endpoint not a URL", EnvTokenEndpoint, h.canary, "token_endpoint"},
		{"bundle missing", EnvCABundle, "", "ca_bundle"},
		{"bundle absent file", EnvCABundle, filepath.Join(h.dir, "absent.pem"), "ca_bundle"},
		{"bundle empty", EnvCABundle, write("empty.pem", nil), "ca_bundle"},
		{"bundle garbage", EnvCABundle, write("garbage.pem", []byte(h.canary)), "ca_bundle"},
		{"bundle with a key", EnvCABundle, write("key.pem", append(append([]byte{}, h.auth.PEM...), keyPEM...)), "ca_bundle"},
		{"audience missing", EnvExpectedAudience, "", "expected_audience"},
		{"audience with a space", EnvExpectedAudience, "a " + h.canary, "expected_audience"},
		{"subject missing", EnvExpectedSubject, "", "expected_subject"},
		{"subject with a newline", EnvExpectedSubject, h.canary + "\n", "expected_subject"},
	}
	for _, tc := range cases {
		env := map[string]string{}
		for k, v := range h.env {
			env[k] = v
		}
		env[tc.key] = tc.value
		h.addSecret(tc.value)
		_, item, ok := LoadConfig(func(k string) string { return env[k] })
		if ok || item.Code() != tc.item {
			t.Errorf("%s: ok=%v item=%q, want refused %q", tc.name, ok, item.Code(), tc.item)
		}
		h.logger.ConfigRefused(item)
	}
	h.expect(testauth.Exactly("config_refused", len(cases)))
	if _, _, ok := LoadConfig(func(k string) string { return h.env[k] }); !ok {
		t.Error("the harness's own configuration is refused")
	}
}

func randomBytes(t *testing.T, n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// The positive control: a canary routed around the log guard (written to
// the log's writer directly, not through logline) must fail the same check
// every test applies, and so must a line with a field outside its kind's set.
func TestCanaryCheckPositiveControl(t *testing.T) {
	h := newHarness(t)
	tok := h.writeAssertion(h.goodClaims())
	h.start(testPolicy())
	h.waitAttempts(1)
	h.stop()
	clean := h.log.Bytes()

	rec := &testauth.Recorder{}
	testauth.CheckNoSecrets(rec, "log", clean, h.allSecrets())
	if len(rec.Failures) != 0 {
		t.Fatal("the clean log already fails the check")
	}
	for _, leak := range []string{
		h.canary,                   // a configuration value's canary
		strings.Split(tok, ".")[1], // the assertion's claims part
		h.env[EnvExpectedSubject],  // a configuration value
		filepath.Base(h.cfg.Token), // too short to be a secret: must not fail
	} {
		rec := &testauth.Recorder{}
		bypassed := append(append([]byte{}, clean...), []byte(`{"time":"x","event":"attempt","detail":"`+leak+`"}`+"\n")...)
		testauth.CheckNoSecrets(rec, "log", bypassed, h.allSecrets())
		short := leak == filepath.Base(h.cfg.Token)
		if short && len(rec.Failures) != 0 {
			t.Errorf("the check fails on a non-secret string")
		}
		if !short && len(rec.Failures) == 0 {
			t.Error("a canary routed around the log guard was not detected")
		}
	}
	// The records the clean log holds, stated for every check below.
	recs := []testauth.Want{testauth.Exactly("start", 1), testauth.AtLeast("attempt", 1), testauth.AtLeast("stop", 1)}
	rec = &testauth.Recorder{}
	for name, bad := range map[string]string{
		"an extra field":               `{"time":"2026-01-01T00:00:00.000Z","event":"stop","squawk_version":"0","contract_version":"1.1","last_success":0,"detail":"x"}`,
		"last_success a string":        `{"time":"2026-01-01T00:00:00.000Z","event":"stop","squawk_version":"0","contract_version":"1.1","last_success":"none"}`,
		"last_success a timestamp":     `{"time":"2026-01-01T00:00:00.000Z","event":"stop","squawk_version":"0","contract_version":"1.1","last_success":"2026-01-01T00:00:00.000Z"}`,
		"last_success a fraction":      `{"time":"2026-01-01T00:00:00.000Z","event":"stop","squawk_version":"0","contract_version":"1.1","last_success":1.5}`,
		"last_success negative":        `{"time":"2026-01-01T00:00:00.000Z","event":"stop","squawk_version":"0","contract_version":"1.1","last_success":-1}`,
		"contract_version not 1.1":     `{"time":"2026-01-01T00:00:00.000Z","event":"stop","squawk_version":"0","contract_version":"1.0","last_success":0}`,
		"an unlisted failure class":    `{"time":"2026-01-01T00:00:00.000Z","event":"attempt","squawk_version":"0","contract_version":"1.1","outcome":"failure","failure_class":"x","retry_count":0,"next_attempt":"2026-01-01T00:00:00.000Z","last_success":0}`,
		"an unlisted config item":      `{"time":"2026-01-01T00:00:00.000Z","event":"config_refused","squawk_version":"0","contract_version":"1.1","config_item":"x"}`,
		"a success without expires_in": `{"time":"2026-01-01T00:00:00.000Z","event":"attempt","squawk_version":"0","contract_version":"1.1","outcome":"success","http_status":200,"retry_count":0,"next_attempt":"2026-01-01T00:00:00.000Z","last_success":0}`,
	} {
		rec = &testauth.Recorder{}
		testauth.CheckLines(rec, append(append([]byte{}, clean...), []byte(bad+"\n")...), recs...)
		if len(rec.Failures) == 0 {
			t.Errorf("a line with %s was not detected", name)
		}
	}
	rec = &testauth.Recorder{}
	testauth.CheckLines(rec, append(append([]byte{}, clean...), []byte(`{"time":"2026-01-01T00:00:00.000Z","event":"stop","squawk_version":"0","contract_version":"1.1","last_success":1767225600}`+"\n")...), recs...)
	if len(rec.Failures) != 0 {
		t.Error("a well-formed stop line was rejected")
	}
}

// Every output squawk writes goes through logline, so no package but
// logline formats output: a source rule, kept with its own positive control.
func TestSourceRules(t *testing.T) {
	forbidden := []string{
		"Insecure" + "SkipVerify", "SystemCert" + "Pool", "net." + "Listen", "Listen" + "Packet",
		"ListenAnd" + "Serve", "http." + "Serve", "golang.org" + "/x/", "os." + "Stderr", "os." + "Stdout", "fmt" + ".",
		`"lo` + `g"`, `"log` + `/slog"`, "print" + "ln(", "httputil", "unsafe" + ".", "os/" + "exec",
	}
	scan := func(name, src string) []string {
		var hits []string
		for _, f := range forbidden {
			if strings.Contains(src, f) {
				hits = append(hits, name+": "+f)
			}
		}
		return hits
	}
	if len(scan("control.go", "tls.Config{"+"Insecure"+"SkipVerify: true}")) == 0 {
		t.Fatal("the source rule does not detect its own positive control")
	}
	root := filepath.Join("..", "..")
	n := 0
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "testauth" || strings.HasPrefix(d.Name(), ".")) && path != root {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		n++
		text := string(src)
		if filepath.Base(path) == "clock_linux.go" {
			// The one use of unsafe: the address the kernel writes the time to.
			text = strings.Replace(text, "uintptr(unsafe"+".Pointer(&ts))", "", 1)
		}
		for _, hit := range scan(path, text) {
			t.Errorf("forbidden in non-test source: %s", hit)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n < 8 {
		t.Fatalf("scanned %d source files, want all of them", n)
	}
	mod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(mod), "require") {
		t.Error("go.mod requires a module: the standard library only")
	}
}
