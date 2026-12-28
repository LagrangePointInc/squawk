package squawk

import (
	"fmt"
	"math"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/LagrangePointInc/squawk/internal/testauth"
)

// step is one request in a scenario: how long it takes in the loop's time
// and how it ends.
type step struct {
	took time.Duration
	end  string // "success", "error" (a 500 answer) or "timeout" (the request bound runs out)
}

// Items 5 and 8 (H6, H7, H9): no two attempt lines are more than five
// minutes apart, jitter included, whatever each request takes from 0 up to
// the request bound: in steady re-trading for each lifetime test 5 states,
// in back-off (a failure taking the whole bound and timing out included),
// and across a success followed by a failure and a failure followed by a
// success. The loop runs on a fake clock that the endpoint advances while
// it answers, and the gap is read from the lines' own time fields.
func TestAttemptLinesWithinFiveMinutes(t *testing.T) {
	high := math.Nextafter(1, 0)
	bound := DefaultPolicy.RequestTimeout
	// A timeout needs the client's own deadline to run out, which is real
	// time; those scenarios use a short bound, which the endpoint also
	// advances the loop's clock by, so the request takes the whole bound in
	// both clocks.
	short := time.Second
	ok := func(d time.Duration) step { return step{d, "success"} }
	bad := func(d time.Duration) step { return step{d, "error"} }
	timeout := step{-1, "timeout"}
	type scenario struct {
		name  string
		life  int
		bound time.Duration
		steps []step
	}
	var cases []scenario
	for _, life := range []int{30, 300, 600} {
		for _, d := range [][2]time.Duration{{0, bound}, {bound, 0}, {0, bound - time.Second}, {bound, bound}} {
			cases = append(cases, scenario{fmt.Sprintf("re-trading, life %d s, requests %v then %v", life, d[0], d[1]), life, bound,
				[]step{ok(d[0]), ok(d[1]), ok(d[0]), ok(d[1])}})
		}
		cases = append(cases,
			scenario{fmt.Sprintf("success then a failure taking the bound, life %d s", life), life, bound,
				[]step{ok(0), bad(bound), ok(0)}},
			scenario{fmt.Sprintf("success then a timeout, life %d s", life), life, short,
				[]step{ok(0), timeout, ok(0)}},
			scenario{fmt.Sprintf("failure then a success taking the bound, life %d s", life), life, bound,
				[]step{bad(0), ok(bound), ok(0)}},
		)
	}
	var backoff []step
	for i := 0; i < 12; i++ {
		backoff = append(backoff, bad(time.Duration(i%2)*bound))
	}
	cases = append(cases, scenario{"back-off to the cap, requests 0 and the bound in turn", 600, bound, backoff})
	var backoffTimeout []step
	for i := 0; i < 9; i++ {
		backoffTimeout = append(backoffTimeout, bad(0))
	}
	backoffTimeout = append(backoffTimeout, timeout, bad(0), timeout, ok(0))
	cases = append(cases, scenario{"back-off to the cap with timeouts", 600, short, backoffTimeout})

	for _, tc := range cases {
		for _, r := range []float64{0, high} {
			t.Run(fmt.Sprintf("%s, jitter %v", tc.name, r), func(t *testing.T) {
				h := newHarness(t)
				clock := newFakeClock()
				p := DefaultPolicy
				p.RequestTimeout = tc.bound
				var mu sync.Mutex
				var starts []time.Time
				h.setHandler(func(w http.ResponseWriter, req *http.Request) {
					mu.Lock()
					n := len(starts)
					starts = append(starts, clock.Now())
					mu.Unlock()
					s := ok(0)
					if n < len(tc.steps) {
						s = tc.steps[n]
					}
					switch s.end {
					case "timeout":
						clock.Advance(tc.bound)
						select {
						case <-req.Context().Done():
						case <-time.After(10 * time.Second):
						}
					case "error":
						clock.Advance(s.took)
						answer(500, "application/json", `{"error":"server_error"}`)(w, req)
					default:
						clock.Advance(s.took)
						h.success(tc.life)(w, req)
					}
				})
				n := len(tc.steps)
				h.expect(testauth.AtLeast("attempt", n))
				runOnClock(t, h, clock, r, func(rn *Runner) { rn.Policy = p }, func() bool { return len(h.attempts()) >= n })
				a := h.attempts()
				if len(a) < n {
					t.Fatalf("%d attempt lines, want %d", len(a), n)
				}
				for i, s := range tc.steps {
					wantOutcome, wantClass := "success", ""
					switch {
					case s.end == "success" && s.took >= time.Duration(tc.life)*time.Second:
						// A token whose life is over when its answer arrives
						// is not written.
						wantOutcome, wantClass = "failure", "bad_response"
					case s.end == "error":
						wantOutcome, wantClass = "failure", "http_error"
					case s.end == "timeout":
						wantOutcome, wantClass = "failure", "timeout"
					}
					want(t, fmt.Sprintf("attempt %d outcome", i), a[i]["outcome"], wantOutcome)
					if wantClass != "" {
						want(t, fmt.Sprintf("attempt %d failure_class", i), a[i]["failure_class"], wantClass)
					}
				}
				mu.Lock()
				s := append([]time.Time(nil), starts...)
				mu.Unlock()
				for i := 1; i < len(a); i++ {
					if d := ts(t, a[i], "time").Sub(ts(t, a[i-1], "time")); d > MaxInterval {
						t.Errorf("attempt lines %d and %d are %v apart, over %v", i-1, i, d, MaxInterval)
					}
					if i < len(s) {
						if d := s[i].Sub(s[i-1]); d > MaxInterval {
							t.Errorf("attempts %d and %d started %v apart, over %v", i-1, i, d, MaxInterval)
						}
					}
				}
			})
		}
	}
}

// The schema check's no-records path: a call that states no
// record cannot pass, on any output, so no caller passes vacuously by
// forgetting to state what its scenario produces.
func TestSchemaCheckStatingNoRecordsFails(t *testing.T) {
	h := newHarness(t)
	h.start(testPolicy())
	h.waitAttempts(1)
	h.stop()
	clean := h.log.Bytes()
	for name, out := range map[string][]byte{
		"a clean run's output": clean,
		"empty output":         nil,
	} {
		rec := &testauth.Recorder{}
		testauth.CheckLines(rec, out)
		if len(rec.Failures) == 0 {
			t.Errorf("%s passed the schema check with no record stated", name)
		}
	}
	rec := &testauth.Recorder{}
	testauth.CheckLines(rec, clean, testauth.Exactly("start", 1), testauth.AtLeast("attempt", 1), testauth.Exactly("stop", 1))
	if len(rec.Failures) != 0 {
		t.Errorf("the clean run's output with its records stated fails: %v", rec.Failures)
	}
}
