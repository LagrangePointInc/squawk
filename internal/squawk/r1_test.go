package squawk

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LagrangePointInc/squawk/internal/logline"
	"github.com/LagrangePointInc/squawk/internal/testauth"
)

// runOnClock runs the loop on clock with the binary's own policy and a fixed
// jitter draw r until done reports true, then stops it. mod, when set,
// changes the runner before it starts. The handler may advance the clock
// while it answers, so a request takes that long in the loop's time.
func runOnClock(t *testing.T, h *harness, clock *fakeClock, r float64, mod func(*Runner), done func() bool) {
	t.Helper()
	c := h.goodClaims()
	c["exp"] = time.Now().Add(48 * time.Hour).Unix()
	h.writeAssertion(c)
	rn := &Runner{
		Cfg: h.cfg, Policy: DefaultPolicy, Log: logline.New(h.log, clock.Now),
		Now: clock.Now, After: clock.After, Rand: func() float64 { return r },
	}
	if mod != nil {
		mod(rn)
	}
	h.run(rn)
	if !waitFor(10*time.Second, done) {
		t.Errorf("the scenario did not complete within 10 s")
	}
	h.stop()
}

func (h *harness) hasEvent(ev string) bool {
	for _, m := range h.lines() {
		if m["event"] == ev {
			return true
		}
	}
	return false
}

// rawSuccess answers 200 with a token and expires_in written as given, so a
// test can send a number no Go integer type in the harness would produce.
func (h *harness) rawSuccess(expiresIn string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := "at." + testauth.Canary(h.t) + h.canary + "." + testauth.Canary(h.t)
		h.addSecret(tok)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": tok,
			"expires_in":   json.RawMessage(expiresIn),
		})
	}
}

var errInjected = errors.New("injected state write failure")

// R1 fixes, state writes (H8, H9, 3.6; 5.1 tests 10 and 16): what the log
// says about a success agrees with what squawk's own volume holds. A failed
// state write is injected through the runner's write seam (deterministic,
// and effective as root, which a read-only directory is not). The success
// whose state cannot be written is not logged as a success; the probes and
// a restarted container's start line read the same last_success as the
// lines before the restart.
func TestFailedStateWriteIsNoSuccess(t *testing.T) {
	for _, tc := range []struct {
		name      string
		failAfter int32 // state writes fail from this request on (1: from the first)
	}{
		{"every state write fails", 1},
		{"the second success's state write fails", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			clock := newFakeClock()
			var calls atomic.Int32
			var failing atomic.Bool
			h.setHandler(func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) >= tc.failAfter {
					failing.Store(true)
				}
				h.success(600)(w, r)
			})
			if tc.failAfter == 1 {
				failing.Store(true)
			}
			runOnClock(t, h, clock, 0.5, func(r *Runner) {
				r.saveFn = func(dir string, s state) error {
					if failing.Load() {
						return errInjected
					}
					return saveState(dir, s)
				}
			}, func() bool { return len(h.attempts()) >= 3 })
			h.expect(testauth.AtLeast("attempt", 3))

			vol, _ := loadState(h.cfg.StateDir)
			volSec := vol.LastSuccess / 1000
			a := h.attempts()
			for i, m := range a {
				if m["outcome"] == "success" && int64(num(m, "last_success")) > volSec {
					t.Errorf("attempt %d logged a success (last_success %d) that squawk's own volume does not carry (%d)", i+1, num(m, "last_success"), volSec)
				}
				if int64(num(m, "last_success")) > volSec {
					t.Errorf("attempt %d carries last_success %d, the volume %d", i+1, num(m, "last_success"), volSec)
				}
			}
			failed := a[tc.failAfter-1]
			want(t, "outcome of the attempt whose state write failed", failed["outcome"], "failure")
			want(t, "its failure_class", failed["failure_class"], "write_failed")
			var stop map[string]any
			for _, m := range h.lines() {
				if m["event"] == "stop" {
					stop = m
				}
			}
			if stop == nil {
				t.Fatal("no stop line")
			}
			// The probes read the volume: startup passes only on what it carries.
			ok, _ := Check(ProbeStartup, h.cfg.Paths, DefaultPolicy, clock.Now())
			if tc.failAfter == 1 && ok {
				t.Error("startup passes on a success squawk's own volume does not carry")
			}
			if tc.failAfter == 2 && !ok {
				t.Error("startup fails although the first success is carried")
			}
			// A restarted container's start line carries what the last line said.
			restart := LastSuccessFromState(h.cfg.StateDir)
			var got int64
			if !restart.IsZero() {
				got = restart.Unix()
			}
			if int64(num(stop, "last_success")) != got {
				t.Errorf("the stop line says last_success %d, a restart's start line would say %d", num(stop, "last_success"), got)
			}
		})
	}
}

// R1 fixes, the lifetime's bound (H6, H7): an expires_in at the edge of
// what a duration holds, through the real decode and the loop. 9223372036 s
// is the largest whole-second count a time.Duration holds: it is accepted,
// its expiry is in the future and the next trade follows H6's rule (the
// 5-minute ceiling). 9223372037 s (the first that wraps), 18446744074 s
// (which wraps to a short positive duration) and the largest int64 are
// refused as bad_response: no token written, no expiry recorded, the next
// attempt by back-off.
func TestHostileLifetime(t *testing.T) {
	for _, tc := range []struct {
		v      string
		accept bool
	}{
		{"9223372036", true},
		{"9223372037", false},
		{"18446744074", false}, // wraps to a positive duration (about 0.29 s)
		{"9223372036854775807", false},
	} {
		t.Run(tc.v, func(t *testing.T) {
			h := newHarness(t)
			clock := newFakeClock()
			var calls atomic.Int32
			var mu sync.Mutex
			var starts []time.Time
			var present bool
			var seen state
			h.setHandler(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				mu.Lock()
				starts = append(starts, clock.Now())
				if n == 2 {
					_, err := os.Stat(h.cfg.Token)
					present = err == nil
					seen, _ = loadState(h.cfg.StateDir)
				}
				mu.Unlock()
				if n == 1 {
					h.rawSuccess(tc.v)(w, r)
					return
				}
				answer(503, "text/html", "<html>"+h.canary+"</html>")(w, r)
			})
			runOnClock(t, h, clock, 0.5, nil, func() bool { return calls.Load() >= 2 && len(h.attempts()) >= 2 })
			h.expect(testauth.AtLeast("attempt", 2))
			mu.Lock()
			defer mu.Unlock()
			a := h.attempts()
			if len(starts) < 2 {
				t.Fatalf("%d requests", len(starts))
			}
			gap := starts[1].Sub(starts[0])
			if tc.accept {
				want(t, "outcome", a[0]["outcome"], "success")
				if f, _ := a[0]["expires_in"].(float64); f != 9223372036 {
					t.Errorf("expires_in = %v", a[0]["expires_in"])
				}
				if !present {
					t.Error("the token file is not on disk at the next attempt")
				}
				if exp := fromMS(seen.TokenExpiry); !exp.After(starts[0]) || seen.TokenExpiry != ms(starts[0].Add(9223372036*time.Second)) {
					t.Errorf("recorded expiry %v, want the trade plus 9223372036 s", exp)
				}
				if c := DefaultPolicy.maxWait(); gap != c {
					t.Errorf("next trade %v after the success, want %v (H6's ceiling: 5 minutes less the request bound and slack)", gap, c)
				}
			} else {
				want(t, "outcome", a[0]["outcome"], "failure")
				want(t, "failure_class", a[0]["failure_class"], "bad_response")
				if present {
					t.Error("a token with an unrepresentable lifetime was written")
				}
				if seen.TokenExpiry != 0 {
					t.Errorf("an expiry was recorded: %v", fromMS(seen.TokenExpiry))
				}
				if lo, hi := 750*time.Millisecond, 1250*time.Millisecond; gap < lo || gap > hi {
					t.Errorf("next attempt %v after the refusal, want the first back-off (%v to %v)", gap, lo, hi)
				}
			}
			if h.hasEvent("token_removed") {
				t.Error("a token_removed line: the token's expiry was taken as past")
			}
		})
	}
}

// R1 fixes, expiry from the request (H7, 5.1 test 9): an endpoint that
// issues a token of life E and holds its answer for D (the clock advanced
// while it answers). For every D, the expiry squawk records is no later than
// issue + E, and the file is removed no later than issue + E plus one Tick
// (the loop's granularity: it removes at the first tick at or after the
// expiry) and no earlier than the request's start + E. A token whose life,
// counted from the request's start, is over when the answer arrives is not
// written at all.
func TestExpiryCountedFromTheRequest(t *testing.T) {
	for _, life := range []int{30, 600} {
		for _, delay := range []time.Duration{0, 3 * time.Second, DefaultPolicy.RequestTimeout - time.Second} {
			t.Run(fmt.Sprintf("E%ds/D%v", life, delay), func(t *testing.T) {
				h := newHarness(t)
				clock := newFakeClock()
				var calls atomic.Int32
				var issued, recorded atomic.Int64
				h.setHandler(func(w http.ResponseWriter, r *http.Request) {
					n := calls.Add(1)
					if n == 1 {
						issued.Store(clock.Now().UnixMilli())
						clock.Advance(delay)
						h.success(life)(w, r)
						return
					}
					if n == 2 {
						st, _ := loadState(h.cfg.StateDir)
						recorded.Store(st.TokenExpiry)
					}
					answer(503, "text/html", "<html>"+h.canary+"</html>")(w, r)
				})
				runOnClock(t, h, clock, 0.5, nil, func() bool { return h.hasEvent("token_removed") })
				h.expect(testauth.Exactly("token_removed", 1), testauth.AtLeast("attempt/success", 1))
				expiry := time.UnixMilli(issued.Load()).Add(time.Duration(life) * time.Second)
				if got := fromMS(recorded.Load()); got.After(expiry) {
					t.Errorf("recorded expiry %v after the token's own expiry (issue + E); the answer took %v", got.Sub(expiry), delay)
				}
				for _, m := range h.lines() {
					if m["event"] != "token_removed" {
						continue
					}
					at := ts(t, m, "time")
					if at.After(expiry.Add(DefaultPolicy.Tick)) {
						t.Errorf("removed %v after the token's own expiry, more than one Tick (%v)", at.Sub(expiry), DefaultPolicy.Tick)
					}
					if at.Before(expiry) {
						t.Errorf("removed %v before its life counted from the request's start", expiry.Sub(at))
					}
				}
			})
		}
	}
	t.Run("life over on arrival", func(t *testing.T) {
		h := newHarness(t)
		clock := newFakeClock()
		var calls atomic.Int32
		var present atomic.Bool
		h.setHandler(func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				clock.Advance(6 * time.Second)
				h.success(5)(w, r)
				return
			}
			_, err := os.Stat(h.cfg.Token)
			present.Store(err == nil)
			answer(503, "text/html", "<html>"+h.canary+"</html>")(w, r)
		})
		runOnClock(t, h, clock, 0.5, nil, func() bool { return len(h.attempts()) >= 2 })
		h.expect(testauth.AtLeast("attempt", 2))
		a := h.attempts()
		want(t, "outcome", a[0]["outcome"], "failure")
		want(t, "failure_class", a[0]["failure_class"], "bad_response")
		if present.Load() || h.hasEvent("token_removed") {
			t.Error("a token whose life was over on arrival was written")
		}
	})
}

// R1 fixes, the schema check's own controls (5.1 test 15): it cannot pass
// vacuously. Empty output fails; output that lacks a kind the scenario
// states it must produce fails, and so does a wrong count; the same output
// with its records stated passes.
func TestSchemaCheckIsNotVacuous(t *testing.T) {
	h := newHarness(t)
	h.start(testPolicy())
	h.waitAttempts(1)
	h.stop()
	clean := h.log.Bytes()
	full := []testauth.Want{testauth.Exactly("start", 1), testauth.AtLeast("attempt", 1), testauth.Exactly("stop", 1)}

	rec := &testauth.Recorder{}
	testauth.CheckLines(rec, clean, full...)
	if len(rec.Failures) != 0 {
		t.Fatalf("the clean log fails the check: %v", rec.Failures)
	}
	for name, out := range map[string][]byte{
		"empty output":     nil,
		"only blank lines": []byte("\n\n"),
	} {
		rec := &testauth.Recorder{}
		testauth.CheckLines(rec, out, full...)
		if len(rec.Failures) == 0 {
			t.Errorf("%s passed the schema check", name)
		}
		// Even when every stated record allows none of a kind, no line at
		// all is not a pass.
		rec = &testauth.Recorder{}
		testauth.CheckLines(rec, out, testauth.Exactly("token_removed", 0))
		if len(rec.Failures) == 0 {
			t.Errorf("%s passed the schema check with records that allow it", name)
		}
	}
	for _, kind := range []string{"start", "attempt", "stop"} {
		var kept []byte
		for _, ln := range splitLines(clean) {
			if testauth.Lines(t, ln)[0]["event"] != kind {
				kept = append(kept, ln...)
			}
		}
		rec := &testauth.Recorder{}
		testauth.CheckLines(rec, kept, full...)
		if len(rec.Failures) == 0 {
			t.Errorf("output with every %s line removed passed the schema check", kind)
		}
	}
	rec = &testauth.Recorder{}
	testauth.CheckLines(rec, clean, append(full, testauth.Exactly("attempt", 99))...)
	if len(rec.Failures) == 0 {
		t.Error("a wrong count passed the schema check")
	}
}

// splitLines returns each non-empty line with its newline.
func splitLines(b []byte) [][]byte {
	var out [][]byte
	start := 0
	for i, c := range b {
		if c == '\n' {
			if i > start {
				out = append(out, b[start:i+1])
			}
			start = i + 1
		}
	}
	if start < len(b) {
		out = append(out, append(append([]byte(nil), b[start:]...), '\n'))
	}
	return out
}
