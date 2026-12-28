package squawk

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/LagrangePointInc/squawk/internal/logline"
	"github.com/LagrangePointInc/squawk/internal/testauth"
)

// reservedRoom is the room the contract reserves for squawk's own disk
// writes, its line and its wake-ups (H6, 10 s in v1.1): the test's own
// figure, not the schedule's constant, so a schedule keeping less fails.
const reservedRoom = 10 * time.Second

// delayStep is one attempt in a delay scenario: how long its request takes
// in the loop's time and how it ends: "success", "error" (a 500 answer), or
// "read" (the token file's read takes the whole request bound).
type delayStep struct {
	took time.Duration
	end  string
}

// delaySplit is how the delay between two attempt lines is spread: the
// loop's wake-up for the next attempt late by wake; the tick's state write
// before that wake-up ending tick past the attempt's due time; and the
// next attempt's own writes before its line (its first state or token
// write) taking writes.
type delaySplit struct {
	name               string
	wake, tick, writes time.Duration
}

func delaySplits(total time.Duration) []delaySplit {
	third := total / 3
	return []delaySplit{
		{"all in the wake-up", total, 0, 0},
		{"all in the attempt's writes", 0, 0, total},
		{"all in the tick's state write", 0, total, 0},
		{"spread", third, third, total - 2*third},
	}
}

// runDelayScenario runs steps on a fake clock with the binary's policy and
// adds the split's delays between attempt k-1's line and attempt k's line:
// attempt k-1 is fast (its writes take nothing), attempt k takes what its
// step says, and squawk's own writes and wake-up between the two lines take
// the split's total. It returns the attempt lines.
func runDelayScenario(t *testing.T, life int, steps []delayStep, k int, sp delaySplit, r float64) []map[string]any {
	t.Helper()
	h := newHarness(t)
	clock := newFakeClock()
	p := DefaultPolicy
	bound := p.RequestTimeout

	var mu sync.Mutex
	reads := 0
	var wakeDone, tickDone, writesDone bool
	attemptLines := func() int { return bytes.Count(h.log.Bytes(), []byte(`"event":"attempt"`)) }
	// due is attempt k's due time, read from attempt k-1's line.
	due := func() (time.Time, bool) {
		a := h.attempts()
		if len(a) < k {
			return time.Time{}, false
		}
		s, _ := a[k-1]["next_attempt"].(string)
		v, err := time.Parse(logline.TimeLayout, s)
		return v, err == nil
	}
	// between: attempt k-1's line is written and attempt k has not started.
	between := func() bool { return reads == k && attemptLines() == k }
	// inK: attempt k has started and its line is not written.
	inK := func() bool { return reads == k+1 && attemptLines() == k }
	attemptWrite := func() {
		if inK() && !writesDone {
			writesDone = true
			clock.Advance(sp.writes)
		}
	}

	h.setHandler(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		i := reads - 1
		mu.Unlock()
		s := delayStep{0, "success"}
		if i < len(steps) {
			s = steps[i]
		}
		switch s.end {
		case "error", "read":
			clock.Advance(s.took)
			answer(500, "application/json", `{"error":"server_error"}`)(w, req)
		default:
			clock.Advance(s.took)
			h.success(life)(w, req)
		}
	})
	n := len(steps)
	h.expect(testauth.AtLeast("attempt", n))
	runOnClock(t, h, clock, r, func(rn *Runner) {
		rn.Policy = p
		rn.readFn = func(cfg *Config, now time.Time) (string, logline.FailureClass) {
			mu.Lock()
			reads++
			i := reads - 1
			mu.Unlock()
			if i < len(steps) && steps[i].end == "read" {
				clock.Advance(bound)
			}
			return readAssertion(cfg, now)
		}
		rn.saveFn = func(dir string, s state) error {
			mu.Lock()
			if inK() {
				attemptWrite()
			} else if between() && !tickDone && sp.tick > 0 {
				if d, ok := due(); ok {
					if now := clock.Now(); now.Before(d) && d.Sub(now) <= p.Tick {
						tickDone = true
						clock.Advance(d.Sub(now) + sp.tick)
					}
				}
			}
			mu.Unlock()
			return saveState(dir, s)
		}
		rn.writeTokenFn = func(path string, data []byte) error {
			mu.Lock()
			attemptWrite()
			mu.Unlock()
			return writeFileAtomic(path, data)
		}
		rn.After = func(d time.Duration) <-chan time.Time {
			ch := make(chan time.Time, 1)
			now := clock.Advance(d)
			mu.Lock()
			if between() && !wakeDone && sp.wake > 0 {
				if dd, ok := due(); ok && !now.Before(dd) {
					wakeDone = true
					now = clock.Advance(sp.wake)
				}
			}
			mu.Unlock()
			ch <- now
			return ch
		}
	}, func() bool { return len(h.attempts()) >= n })
	a := h.attempts()
	if len(a) < n {
		t.Fatalf("%d attempt lines, want %d", len(a), n)
	}
	mu.Lock()
	applied := map[string]bool{"wake": wakeDone, "tick": tickDone, "writes": writesDone}
	mu.Unlock()
	for name, d := range map[string]time.Duration{"wake": sp.wake, "tick": sp.tick, "writes": sp.writes} {
		if d > 0 && !applied[name] {
			t.Errorf("the %s delay was not applied", name)
		}
	}
	for i, s := range steps {
		switch s.end {
		case "success":
			if s.took < time.Duration(life)*time.Second {
				want(t, fmt.Sprintf("attempt %d outcome", i), a[i]["outcome"], "success")
			}
		case "error":
			want(t, fmt.Sprintf("attempt %d failure_class", i), a[i]["failure_class"], "http_error")
		case "read":
			want(t, fmt.Sprintf("attempt %d failure_class", i), a[i]["failure_class"], "timeout")
		}
	}
	return a
}

func largestGap(t *testing.T, a []map[string]any) (time.Duration, int) {
	t.Helper()
	var max time.Duration
	at := 0
	for i := 1; i < len(a); i++ {
		if d := ts(t, a[i], "time").Sub(ts(t, a[i-1], "time")); d > max {
			max, at = d, i
		}
	}
	return max, at
}

// H6, H7, H9, tests 5 and 8: no two attempt
// lines are more than five minutes apart, jitter included, while squawk's
// own disk writes and wake-ups between them take at most the reserved room,
// for requests from 0 up to the bound, in re-trading, in back-off and across
// a change between them; and the condition is exact: past the room the
// promise does not hold, and the control shows it. The delays are put where
// they cost most: after a fast attempt, before and in an attempt whose read
// and request take the whole bound.
func TestAttemptLinesWithinFiveMinutesWithinTheRoom(t *testing.T) {
	high := math.Nextafter(1, 0)
	bound := DefaultPolicy.RequestTimeout
	ok := func(d time.Duration) delayStep { return delayStep{d, "success"} }
	bad := func(d time.Duration) delayStep { return delayStep{d, "error"} }
	readAll := delayStep{0, "read"}
	type scenario struct {
		name  string
		life  int
		steps []delayStep
		k     int
	}
	var backoff []delayStep
	for i := 0; i < 9; i++ {
		backoff = append(backoff, bad(0))
	}
	with := func(prefix []delayStep, s ...delayStep) []delayStep {
		return append(append([]delayStep(nil), prefix...), s...)
	}
	var cases []scenario
	for _, life := range []int{30, 300, 600} {
		cases = append(cases,
			scenario{fmt.Sprintf("re-trading, life %d s, a fast success then one taking the bound", life), life,
				[]delayStep{ok(0), ok(bound), ok(0)}, 1},
			scenario{fmt.Sprintf("a fast success then a failure taking the bound, life %d s", life), life,
				[]delayStep{ok(0), bad(bound), ok(0)}, 1},
			scenario{fmt.Sprintf("a fast success then a read taking the bound, life %d s", life), life,
				[]delayStep{ok(0), readAll, ok(0)}, 1},
			scenario{fmt.Sprintf("back-off at the cap then a success taking the bound, life %d s", life), life,
				with(backoff, ok(bound), ok(0)), len(backoff)},
		)
	}
	cases = append(cases,
		scenario{"back-off at the cap then a failure taking the bound", 600, with(backoff, bad(bound), bad(0)), len(backoff)},
		scenario{"back-off at the cap then a read taking the bound", 600, with(backoff, readAll, bad(0)), len(backoff)},
	)
	for _, tc := range cases {
		for _, sp := range delaySplits(reservedRoom) {
			for _, r := range []float64{0, high} {
				t.Run(fmt.Sprintf("%s, room %s, jitter %v", tc.name, sp.name, r), func(t *testing.T) {
					a := runDelayScenario(t, tc.life, tc.steps, tc.k, sp, r)
					gap, at := largestGap(t, a)
					t.Logf("largest gap between attempt lines: %v (lines %d and %d)", gap, at-1, at)
					if gap > MaxInterval {
						t.Errorf("attempt lines %d and %d are %v apart, over %v, with delays within the room", at-1, at, gap, MaxInterval)
					}
				})
			}
		}
	}
	// The control: one second past the room, in the case the ceiling
	// governs (600 s, a fast success then one taking the bound), the gap is
	// over five minutes. A schedule that kept more room than stated passes
	// this case's gap, and one that kept less fails the cases above.
	for _, sp := range delaySplits(reservedRoom + time.Second) {
		for _, r := range []float64{0, high} {
			t.Run(fmt.Sprintf("control: the room plus 1 s %s, life 600 s, jitter %v", sp.name, r), func(t *testing.T) {
				a := runDelayScenario(t, 600, []delayStep{ok(0), ok(bound), ok(0)}, 1, sp, r)
				gap := ts(t, a[1], "time").Sub(ts(t, a[0], "time"))
				t.Logf("gap between attempt lines 0 and 1: %v", gap)
				if gap <= MaxInterval {
					t.Errorf("attempt lines 0 and 1 are %v apart with delays 1 s past the room, want over %v", gap, MaxInterval)
				}
			})
		}
	}
}

// H6: the token file's read and the request together take no
// more than the request bound from the attempt's start. The read is made to
// take readTook; an endpoint answering 1 s before what the read has left of
// the bound succeeds; one answering 1 s after it fails timeout with its line
// (it would have had 1 s to spare had the request been given the whole
// bound); a read taking the whole bound sends no request and fails timeout.
func TestReadCountedInsideTheRequestBound(t *testing.T) {
	const bound = 4 * time.Second
	const readTook = 2 * time.Second
	for _, tc := range []struct {
		name     string
		read     time.Duration
		answer   time.Duration
		outcome  string
		class    string
		requests int
	}{
		{"an answer 1 s before what the read left", readTook, bound - readTook - time.Second, "success", "", 1},
		{"an answer 1 s after what the read left", readTook, bound - readTook + time.Second, "failure", "timeout", 1},
		{"a read taking the whole bound", bound, 0, "failure", "timeout", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			reads, firstRequests := 0, 0
			var mu sync.Mutex
			h.setHandler(func(w http.ResponseWriter, req *http.Request) {
				mu.Lock()
				if reads == 1 {
					firstRequests++
				}
				mu.Unlock()
				select {
				case <-time.After(tc.answer):
					h.success(300)(w, req)
				case <-req.Context().Done():
				}
			})
			p := testPolicy()
			p.RequestTimeout = bound
			p.LiveBound = 2 * bound
			h.run(&Runner{Cfg: h.cfg, Policy: p, Log: h.logger, readFn: func(cfg *Config, now time.Time) (string, logline.FailureClass) {
				mu.Lock()
				reads++
				first := reads == 1
				mu.Unlock()
				if first {
					time.Sleep(tc.read)
				}
				return readAssertion(cfg, now)
			}})
			a := h.waitAttempts(1)
			h.stop()
			want(t, "outcome", a[0]["outcome"], tc.outcome)
			if tc.class != "" {
				want(t, "failure_class", a[0]["failure_class"], tc.class)
			}
			// Only the first attempt's read is slowed; count its requests.
			mu.Lock()
			got := firstRequests
			mu.Unlock()
			if got != tc.requests {
				t.Errorf("the first attempt sent %d requests, want %d", got, tc.requests)
			}
		})
	}
}

// F4: the token write has a failure seam. The lowering write succeeds and
// the token write fails: the attempt is write_failed with the previous
// success in its line and in the volume, the token on disk is the previous
// one, and it is removed no later than the lower recorded expiry (the new
// token's), in the run and after a restart on the same directories, to one
// tick.
func TestTokenWriteFailsAfterLowering(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprintf("restart %v", restart), func(t *testing.T) {
			h := newHarness(t)
			var mu sync.Mutex
			calls := 0
			h.setHandler(func(w http.ResponseWriter, req *http.Request) {
				mu.Lock()
				calls++
				n := calls
				mu.Unlock()
				switch n {
				case 1:
					h.success(4)(w, req)
				case 2:
					h.success(1)(w, req)
				default:
					answer(500, "application/json", `{"error":"server_error"}`)(w, req)
				}
			})
			p := testPolicy()
			p.Floor = 100 * time.Millisecond
			p.Tick = 250 * time.Millisecond
			writes := 0
			fail := errors.New("the token write fails")
			h.run(&Runner{Cfg: h.cfg, Policy: p, Log: h.logger, Rand: func() float64 { return 0.5 },
				writeTokenFn: func(path string, data []byte) error {
					mu.Lock()
					writes++
					n := writes
					mu.Unlock()
					if n == 2 {
						return fail
					}
					return writeFileAtomic(path, data)
				}})
			a := h.waitAttempts(1)
			want(t, "attempt 0 outcome", a[0]["outcome"], "success")
			first, err := os.ReadFile(h.cfg.Token)
			if err != nil {
				t.Fatal(err)
			}
			a = h.waitAttempts(2)
			if restart {
				h.stop()
			}
			want(t, "attempt 1 outcome", a[1]["outcome"], "failure")
			want(t, "attempt 1 failure_class", a[1]["failure_class"], "write_failed")
			want(t, "attempt 1 last_success", num(a[1], "last_success"), num(a[0], "last_success"))
			vol, _ := loadState(h.cfg.StateDir)
			if vol.LastSuccess/1000 != int64(num(a[0], "last_success")) {
				t.Errorf("the volume's last success %d, want the previous success %d", vol.LastSuccess/1000, num(a[0], "last_success"))
			}
			if got, err := os.ReadFile(h.cfg.Token); err != nil || !bytes.Equal(got, first) {
				t.Errorf("the token on disk is not the previous one (%v)", err)
			}
			// The second trade's expiry: its attempt's start plus 1 s, which
			// lies before the first token's (its start plus 4 s).
			lowered := fromMS(vol.TokenExpiry)
			if latest := ts(t, a[1], "time").Add(time.Second); lowered.After(latest) || vol.TokenExpiry == 0 {
				t.Errorf("the volume's token expiry %v, want the second token's, no later than %v", lowered, latest)
			}
			if restart {
				h.run(&Runner{Cfg: h.cfg, Policy: p, Log: h.logger})
			}
			h.expect(testauth.AtLeast("token_removed", 1))
			var removed time.Time
			if !waitFor(10*time.Second, func() bool {
				_, err := os.Stat(h.cfg.Token)
				removed = time.Now()
				return errors.Is(err, os.ErrNotExist)
			}) {
				t.Fatal("the token was not removed")
			}
			if late := removed.Sub(lowered); late > p.Tick {
				t.Errorf("the token was removed %v after the lower recorded expiry, over one tick (%v)", late, p.Tick)
			}
			h.waitFor("token_removed")
			h.stop()
		})
	}
}

func (h *harness) waitFor(event string) {
	h.t.Helper()
	if !waitFor(10*time.Second, func() bool { return h.hasEvent(event) }) {
		h.t.Fatalf("no %s line", event)
	}
}

// F3: a scenario that ran no loop and states no record fails on any output
// that is not empty, blank lines included; empty output passes.
func TestNoRecordScenarioFailsOnBlankOutput(t *testing.T) {
	h := newHarness(t)
	for _, tc := range []struct {
		name string
		out  string
		fail bool
	}{
		{"empty output", "", false},
		{"one newline", "\n", true},
		{"two newlines", "\n\n", true},
		{"a space and a newline", " \n", true},
	} {
		rec := &testauth.Recorder{}
		h.checkRecordsTo(rec, []byte(tc.out))
		if failed := len(rec.Failures) != 0; failed != tc.fail {
			t.Errorf("%s: the no-record check failed %v, want %v", tc.name, failed, tc.fail)
		}
	}
}
