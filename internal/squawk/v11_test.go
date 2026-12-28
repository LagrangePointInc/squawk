package squawk

import (
	"bytes"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LagrangePointInc/squawk/internal/logline"
)

// clockRun runs the loop on a fake clock with the binary's own policy and a
// fixed jitter draw r, the endpoint answering at once (no time passes during
// a request), and returns the clock times at which requests arrived.
func clockRun(t *testing.T, h *harness, handler http.HandlerFunc, r float64, attempts int) (*fakeClock, []time.Time) {
	t.Helper()
	clock := newFakeClock()
	var mu sync.Mutex
	var starts []time.Time
	h.setHandler(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		starts = append(starts, clock.Now())
		mu.Unlock()
		handler(w, req)
	})
	c := h.goodClaims()
	c["exp"] = time.Now().Add(48 * time.Hour).Unix()
	h.writeAssertion(c)
	h.run(&Runner{
		Cfg: h.cfg, Policy: DefaultPolicy, Log: logline.New(h.log, clock.Now),
		Now: clock.Now, After: clock.After, Rand: func() float64 { return r },
	})
	h.waitAttempts(attempts)
	h.stop()
	mu.Lock()
	defer mu.Unlock()
	return clock, append([]time.Time(nil), starts...)
}

// Item 5, H6's rule: the next trade after a success, for each lifetime the
// contract states, at the jitter's extremes and middle, through the loop on
// a fake clock with the binary's own policy. 30 s: exactly 10 s (the floor
// governs); 300 s: 150 s to 210 s (the band governs); 600 s: exactly 260 s
// (the ceiling governs: 5 minutes less the 30 s request bound and the 10 s
// of reserved room, counted from the success's attempt start).
func TestRetradeRule(t *testing.T) {
	high := math.Nextafter(1, 0)
	cases := []struct {
		life   int
		r      float64
		lo, hi time.Duration
	}{
		{30, 0, 10 * time.Second, 10 * time.Second},
		{30, 0.5, 10 * time.Second, 10 * time.Second},
		{30, high, 10 * time.Second, 10 * time.Second},
		{300, 0, 150 * time.Second, 150 * time.Second},
		{300, 0.5, 180 * time.Second, 180 * time.Second},
		{300, high, 210*time.Second - time.Millisecond, 210 * time.Second},
		{600, 0, 260 * time.Second, 260 * time.Second},
		{600, 0.5, 260 * time.Second, 260 * time.Second},
		{600, high, 260 * time.Second, 260 * time.Second},
	}
	for _, tc := range cases {
		h := newHarness(t)
		_, s := clockRun(t, h, h.success(tc.life), tc.r, 2)
		a := h.attempts()
		if len(s) < 2 {
			t.Fatalf("expires_in %d: %d requests", tc.life, len(s))
		}
		want(t, "outcome", a[0]["outcome"], "success")
		if d := s[1].Sub(s[0]); d < tc.lo || d > tc.hi {
			t.Errorf("expires_in %d s, jitter %v: next trade %v after the success, want %v to %v", tc.life, tc.r, d, tc.lo, tc.hi)
		}
		if d := ts(t, a[0], "next_attempt").Sub(ts(t, a[0], "time")); d < tc.lo-time.Millisecond || d > tc.hi {
			t.Errorf("expires_in %d s, jitter %v: next_attempt %v after the line, want %v to %v", tc.life, tc.r, d, tc.lo, tc.hi)
		}
	}
}

// Item 10, startup (H8): startup passes on a current token with
// at least the margin left (M, the larger of 30 s and E/5, of E counted from
// the trade), or on a success recorded earlier in the pod's life; with no
// success recorded it fails with (i) no token on disk, (ii) a token with
// less than the margin left (E 300 s: 59 s left fails, 61 s left passes), or
// (iii) a token past its expiry.
func TestStartupProbe(t *testing.T) {
	h := newHarness(t)
	clockRun(t, h, h.success(300), 0.5, 1)
	st, ok := loadState(h.cfg.StateDir)
	if !ok || st.LastSuccess == 0 {
		t.Fatal("no success recorded")
	}
	traded := fromMS(st.LastSuccess)
	check := func(at time.Duration) (bool, string) {
		ok, code := Check(ProbeStartup, h.cfg.Paths, DefaultPolicy, traded.Add(at))
		return ok, code.Code()
	}
	// The pod's success is recorded: startup passes, token or not.
	if ok, code := check(time.Second); !ok || code != "" {
		t.Errorf("startup with a current token = %v %q", ok, code)
	}
	// Nothing recorded: only the token on disk can open the gate.
	unrecorded := st
	unrecorded.LastSuccess = 0
	if err := saveState(h.cfg.StateDir, unrecorded); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		at   time.Duration
		want bool
	}{
		{"61 s left", 239 * time.Second, true},
		{"59 s left (less than the margin)", 241 * time.Second, false},
		{"past its expiry", 301 * time.Second, false},
	} {
		if ok, code := check(c.at); ok != c.want || (ok && code != "") {
			t.Errorf("startup with no success recorded and a token with %s = %v %q, want %v", c.name, ok, code, c.want)
		}
	}
	if err := os.Remove(h.cfg.Token); err != nil {
		t.Fatal(err)
	}
	if ok, _ := check(time.Second); ok {
		t.Error("startup passes with no success recorded and no token on disk")
	}
	// A restarted container with the pod's success recorded and no token on
	// disk (an outage outlasted the token) is not held at startup.
	if err := saveState(h.cfg.StateDir, st); err != nil {
		t.Fatal(err)
	}
	for _, p := range []Probe{ProbeStartup, ProbeReadiness} {
		if ok, code := Check(p, h.cfg.Paths, DefaultPolicy, traded.Add(time.Hour)); !ok || code.Code() != "" {
			t.Errorf("probe %d an hour later with a recorded success and no token = %v %q, want pass", p, ok, code.Code())
		}
	}
}

// Item 10, readiness (H8, H14): once startup has passed, readiness stays
// passing, with no output, through every kind of trade failure: the authorization server's
// error answers, transport failures, every local check, the token removed
// at its expiry and a token that cannot be written. Each failure is shown
// by the line instead.
func TestReadinessHoldsThroughEveryFailure(t *testing.T) {
	h := newHarness(t)
	h.setHandler(h.success(1))
	p := testPolicy()
	p.Floor = 20 * time.Millisecond
	p.RequestTimeout = 300 * time.Millisecond
	h.start(p)
	if !waitFor(5*time.Second, func() bool { a := h.attempts(); return len(a) > 0 && a[len(a)-1]["outcome"] == "success" }) {
		t.Fatal("no success")
	}
	ready := func(what string) {
		t.Helper()
		for _, pr := range []Probe{ProbeStartup, ProbeReadiness, ProbeLiveness} {
			if ok, code := h.probe(pr); !ok || code != "" {
				t.Errorf("after %s: probe %d = %v %q, want pass and no output", what, pr, ok, code)
			}
		}
	}
	await := func(class string) {
		t.Helper()
		n := len(h.attempts())
		if !waitFor(5*time.Second, func() bool {
			a := h.attempts()
			return len(a) > n && a[len(a)-1]["failure_class"] == class
		}) {
			t.Fatalf("no %s attempt", class)
		}
		ready(class)
	}
	ready("a success")
	h.setHandler(answer(500, "text/html", "<html>"+h.canary+"</html>"))
	await("http_error")
	h.setHandler(answer(400, "application/json", `{"error":"invalid_grant","error_description":"`+h.canary+`"}`))
	await("http_error")
	h.setHandler(answer(200, "application/json", "{"+h.canary))
	await("bad_response")
	h.setHandler(func(w http.ResponseWriter, r *http.Request) {
		if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
			_ = c.Close()
		}
	})
	await("connect")
	h.setHandler(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	})
	await("timeout")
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
	ready("the token removed")
	h.setHandler(answer(500, "application/json", `{"error":"server_error"}`))
	for _, c := range []struct {
		class  string
		mutate func(c map[string]any)
	}{
		{"audience_mismatch", func(c map[string]any) { c["aud"] = "https://issuer.example.com/realms/other" }},
		{"subject_mismatch", func(c map[string]any) { c["sub"] = "system:serviceaccount:other:app" }},
		{"token_expired", func(c map[string]any) { c["exp"] = time.Now().Unix() - 5 }},
	} {
		cl := h.goodClaims()
		c.mutate(cl)
		h.writeAssertion(cl)
		await(c.class)
	}
	h.writeAssertionRaw("not-a-token\n")
	await("token_unreadable")
	if err := os.Remove(h.cfg.Assertion); err != nil {
		t.Fatal(err)
	}
	await("no_token_file")
	// The token cannot be written: its directory is replaced by a file
	// (this holds for root too).
	h.writeAssertion(h.goodClaims())
	dir := filepath.Dir(h.cfg.Token)
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h.setHandler(h.success(1))
	await("write_failed")
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if !waitFor(5*time.Second, func() bool { a := h.attempts(); return a[len(a)-1]["outcome"] == "success" }) {
		t.Fatal("no success after the directory came back")
	}
	ready("recovery")
}

// Item 16, with item 15's type: last_success is the pod's, a whole number of
// Unix seconds: 0 on every line before the pod's first success, then the
// trade's second, kept in squawk's own volume and carried by a restarted
// container's start line and every line after it; a new pod (an empty own
// volume) starts again at 0.
func TestLastSuccessIsThePods(t *testing.T) {
	h := newHarness(t)
	var calls atomic.Int32
	h.setHandler(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) <= 2 {
			answer(503, "text/html", h.canary)(w, r)
			return
		}
		h.success(300)(w, r)
	})
	h.start(testPolicy())
	if !waitFor(5*time.Second, func() bool { a := h.attempts(); return len(a) > 0 && a[len(a)-1]["outcome"] == "success" }) {
		t.Fatal("no success")
	}
	h.stop()
	st, _ := loadState(h.cfg.StateDir)
	pod := float64(fromMS(st.LastSuccess).Unix())
	if pod <= 0 {
		t.Fatal("no success recorded in squawk's own volume")
	}
	l := h.lines()
	want(t, "start last_success", l[0]["last_success"], 0)
	seen := false
	for _, m := range l[1:] {
		if m["event"] == "attempt" && m["outcome"] == "success" {
			seen = true
		}
		v := m["last_success"]
		if !seen {
			want(t, "last_success before the first success", v, 0)
		} else {
			want(t, "last_success after the first success", v, pod)
		}
	}
	// The container restarts within the pod; the trade now fails.
	h.setHandler(answer(503, "text/html", h.canary))
	n := len(l)
	h.start(testPolicy())
	if !waitFor(5*time.Second, func() bool { return len(h.attempts()) > len(h.attemptsIn(l))+1 }) {
		t.Fatal("no attempts after the restart")
	}
	h.stop()
	after := h.lines()[n:]
	want(t, "restarted container's first event", after[0]["event"], "start")
	for _, m := range after {
		want(t, "last_success after the restart ("+m["event"].(string)+")", m["last_success"], pod)
	}
	// A new pod: squawk's own volume starts empty.
	if err := os.Remove(filepath.Join(h.cfg.StateDir, stateFile)); err != nil {
		t.Fatal(err)
	}
	m := len(h.lines())
	h.start(testPolicy())
	h.waitAttempts(len(h.attempts()) + 1)
	h.stop()
	for _, ln := range h.lines()[m:] {
		want(t, "last_success in a new pod", ln["last_success"], 0)
	}
}

func (h *harness) attemptsIn(lines []map[string]any) []map[string]any {
	var out []map[string]any
	for _, m := range lines {
		if m["event"] == "attempt" {
			out = append(out, m)
		}
	}
	return out
}

// Item 17: the probes write nothing to the log, whatever the state they
// read: the log is the same, byte for byte, before and after every probe at
// every point of a token's life and past the liveness bound.
func TestProbesWriteNothingToTheLog(t *testing.T) {
	h := newHarness(t)
	h.start(testPolicy())
	h.waitAttempts(1)
	h.stop()
	before := h.log.Bytes()
	now := time.Now()
	for _, at := range []time.Duration{0, time.Minute, 5 * time.Minute, time.Hour} {
		for _, p := range []Probe{ProbeStartup, ProbeReadiness, ProbeLiveness} {
			Check(p, h.cfg.Paths, DefaultPolicy, now.Add(at))
		}
	}
	_ = os.Remove(h.cfg.Token)
	_ = os.Remove(h.cfg.Assertion)
	for _, p := range []Probe{ProbeStartup, ProbeReadiness, ProbeLiveness} {
		Check(p, h.cfg.Paths, DefaultPolicy, now)
		Check(p, Paths{StateDir: filepath.Join(h.dir, "absent")}, DefaultPolicy, now)
	}
	if !bytes.Equal(before, h.log.Bytes()) {
		t.Error("the log changed while only probes ran")
	}
}

// H6's numbers are the contract's, not the build's: the binary's policy
// holds them.
func TestDefaultPolicyIsTheContracts(t *testing.T) {
	p := DefaultPolicy
	if p.Fraction-p.Jitter != 0.5 || math.Abs(p.Fraction+p.Jitter-0.7) > 1e-12 {
		t.Errorf("re-trade band %v to %v of expires_in, want 0.5 to 0.7", p.Fraction-p.Jitter, p.Fraction+p.Jitter)
	}
	if p.Floor != 10*time.Second {
		t.Errorf("floor %v, want 10 s", p.Floor)
	}
	if MaxInterval != 5*time.Minute {
		t.Errorf("ceiling %v, want 5 minutes", MaxInterval)
	}
	// The ceiling after a success: 5 minutes less the request bound (30 s)
	// and the reserved room (10 s), 260 s, as test 5's 600 s case states.
	if p.RequestTimeout != 30*time.Second || scheduleSlack != 10*time.Second {
		t.Errorf("request bound %v and reserved room %v, want 30 s and 10 s", p.RequestTimeout, scheduleSlack)
	}
	for _, r := range []float64{0, 0.5, math.Nextafter(1, 0)} {
		if d := p.afterSuccess(24*time.Hour, r); d != 260*time.Second {
			t.Errorf("the ceiling after a success, jitter %v: %v, want 260 s", r, d)
		}
	}
	if hi := time.Duration(float64(p.BackoffCap) * (1 + p.BackoffJitter)); hi > MaxInterval {
		t.Errorf("back-off reaches %v with jitter, over the ceiling", hi)
	}
}
