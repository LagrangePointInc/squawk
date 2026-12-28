package squawk

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LagrangePointInc/squawk/internal/testauth"
)

// R2 fixes, a failed state write and a restart (H8, H9, 3.6; 5.1 tests 9
// and 10): whatever squawk's own volume holds about the token on disk is
// never later than that token's own expiry, so a restarted container removes
// the file no later than its own expiry (to the loop's Tick), whichever
// token it is. Two successes in a row, the first with lifetime E1 and the
// second with E2, both orders of a long and a short lifetime; from the k-th
// state write after the second trade begins, every state write fails, in
// this run and in the restarted one (the token endpoint then down). The
// volume and the lines keep the first success.
func TestFailedStateWriteThenRestart(t *testing.T) {
	for _, lives := range [][2]int{{3600, 120}, {120, 3600}} {
		for _, k := range []int32{1, 2, 3} {
			t.Run(fmt.Sprintf("E1=%ds/E2=%ds/fail-from-write-%d", lives[0], lives[1], k), func(t *testing.T) {
				failedWriteThenRestart(t, lives[0], lives[1], k)
			})
		}
	}
}

func failedWriteThenRestart(t *testing.T, e1, e2 int, k int32) {
	h := newHarness(t)
	clock := newFakeClock()
	var calls atomic.Int32
	var mu sync.Mutex
	var starts [2]time.Time // each trade's attempt start, as the runner read it
	var first []byte        // the first token, read off the disk at the second trade
	var last atomic.Int64
	var failing atomic.Bool
	var writes atomic.Int32 // state writes since the second trade began
	h.setHandler(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		mu.Lock()
		defer mu.Unlock()
		switch n {
		case 1:
			starts[0] = time.Unix(0, last.Load())
			h.success(e1)(w, r)
		case 2:
			starts[1] = time.Unix(0, last.Load())
			first, _ = os.ReadFile(h.cfg.Token)
			writes.Store(0)
			if k == 1 {
				failing.Store(true)
			}
			h.success(e2)(w, r)
		default:
			answer(503, "text/html", "<html>"+h.canary+"</html>")(w, r)
		}
	})
	var hold atomic.Bool // the first run's wait never ends once the second trade is logged
	mod := func(rn *Runner) {
		rn.Now = func() time.Time { t := clock.Now(); last.Store(t.UnixNano()); return t }
		rn.saveFn = func(dir string, s state) error {
			if calls.Load() >= 2 && writes.Add(1) >= k {
				failing.Store(true)
			}
			if failing.Load() {
				return errInjected
			}
			return saveState(dir, s)
		}
	}
	runOnClock(t, h, clock, 0.5, func(rn *Runner) {
		mod(rn)
		rn.After = func(d time.Duration) <-chan time.Time {
			if hold.Load() {
				return make(chan time.Time)
			}
			if calls.Load() >= 2 {
				hold.Store(true)
				return make(chan time.Time)
			}
			return clock.After(d)
		}
	}, func() bool { return hold.Load() })
	if !failing.Load() {
		t.Fatal("no state write failed after the second trade")
	}
	disk, err := os.ReadFile(h.cfg.Token)
	if err != nil {
		t.Fatalf("no token on disk before the restart: %v", err)
	}
	mu.Lock()
	s1, s2 := starts[0], starts[1]
	onDisk := s2.Add(time.Duration(e2) * time.Second) // the token on disk's own expiry, counted from its attempt's start
	if bytes.Equal(disk, first) {
		onDisk = s1.Add(time.Duration(e1) * time.Second)
	}
	mu.Unlock()
	// The safe side: the earliest expiry squawk knew of a token it wrote.
	earliest := s1.Add(time.Duration(min(e1, e2)) * time.Second)
	if earliest.After(onDisk) {
		earliest = onDisk
	}
	restartAt := clock.Now()
	end := s1.Add(time.Duration(e1) * time.Second)
	if e := s2.Add(time.Duration(e2) * time.Second); e.After(end) {
		end = e
	}
	end = end.Add(3 * DefaultPolicy.Tick)

	// The restart: a new runner on the same directories, every state write
	// still failing, the endpoint down.
	var gone atomic.Int64 // the loop's time at which the file was first seen absent
	runOnClock(t, h, clock, 0.5, func(rn *Runner) {
		mod(rn)
		rn.After = func(d time.Duration) <-chan time.Time {
			if _, err := os.Stat(h.cfg.Token); err != nil {
				gone.CompareAndSwap(0, clock.Now().UnixNano())
			}
			if !clock.Now().Before(end) {
				return make(chan time.Time)
			}
			return clock.After(d)
		}
	}, func() bool { return !clock.Now().Before(end) })
	h.expect(testauth.AtLeast("attempt/success", 1), testauth.AtLeast("attempt", 3))

	if gone.Load() == 0 {
		t.Fatalf("the token file is still on disk %v after the restart, past every token's expiry", clock.Now().Sub(restartAt))
	}
	at := time.Unix(0, gone.Load())
	if late := at.Sub(onDisk); late > DefaultPolicy.Tick {
		t.Errorf("after the restart the token on disk was kept %v past its own expiry, more than one Tick (%v)", late, DefaultPolicy.Tick)
	}
	for _, m := range h.lines() {
		if m["event"] == "token_removed" {
			if rm := ts(t, m, "time"); rm.Before(earliest) {
				t.Errorf("a token was removed %v before the earliest expiry squawk recorded", earliest.Sub(rm))
			}
		}
	}

	// The lines and the volume agree on last_success; when the second
	// success's own state write failed, both keep the first success.
	vol, _ := loadState(h.cfg.StateDir)
	volSec := vol.LastSuccess / 1000
	a := h.attempts()
	if k == 1 {
		want(t, "the second trade's outcome", a[1]["outcome"], "failure")
		want(t, "its failure_class", a[1]["failure_class"], "write_failed")
	}
	if a[1]["outcome"] != "success" && volSec != s1.Unix() {
		t.Errorf("the second success was not logged, the volume's last_success is %d, the first success's %d", volSec, s1.Unix())
	}
	runs := 0
	for _, m := range h.lines() {
		if m["event"] == "start" {
			runs++
			if runs == 2 && int64(num(m, "last_success")) != volSec {
				t.Errorf("the restart's start line says last_success %d, the volume %d", num(m, "last_success"), volSec)
			}
			continue
		}
		if int64(num(m, "last_success")) > volSec {
			t.Errorf("a %v line carries last_success %d, which the volume does not (%d)", m["event"], num(m, "last_success"), volSec)
		}
	}
}

// R2 fixes, the token's life counted from the attempt's own start (H7; 5.1
// test 9): the attempt's start, the request's arrival at the endpoint and
// the answer's arrival are three distinct times, each more than a Tick
// apart. The token is removed at the attempt's start plus E (to the Tick),
// not before it, and not at the arrival or the answer plus E.
func TestRemovalCountedFromTheAttemptStart(t *testing.T) {
	const life = 60
	transit, answering := 2*DefaultPolicy.Tick, 2*DefaultPolicy.Tick
	h := newHarness(t)
	clock := newFakeClock()
	var calls atomic.Int32
	var last, start, arrival, answered atomic.Int64
	h.setHandler(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			start.Store(last.Load())
			arrival.Store(clock.Advance(transit).UnixNano())
			answered.Store(clock.Advance(answering).UnixNano())
			h.success(life)(w, r)
			return
		}
		answer(503, "text/html", "<html>"+h.canary+"</html>")(w, r)
	})
	runOnClock(t, h, clock, 0.5, func(rn *Runner) {
		rn.Now = func() time.Time { t := clock.Now(); last.Store(t.UnixNano()); return t }
	}, func() bool { return h.hasEvent("token_removed") })
	h.expect(testauth.Exactly("token_removed", 1), testauth.Exactly("attempt/success", 1))
	E := time.Duration(life) * time.Second
	s, arr, ans := time.Unix(0, start.Load()), time.Unix(0, arrival.Load()), time.Unix(0, answered.Load())
	// squawk's own volume records times to the millisecond.
	due := time.UnixMilli(s.Add(E).UnixMilli())
	if !s.Before(arr) || !arr.Before(ans) {
		t.Fatalf("the attempt's start %v, the arrival %v and the answer %v are not three distinct times in order", s, arr, ans)
	}
	for _, m := range h.lines() {
		if m["event"] != "token_removed" {
			continue
		}
		at := ts(t, m, "time")
		if at.Before(due) {
			t.Errorf("removed %v before the attempt's start plus E", due.Sub(at))
		}
		if late := at.Sub(due); late > DefaultPolicy.Tick {
			t.Errorf("removed %v after the attempt's start plus E, more than one Tick", late)
		}
		if !at.Before(arr.Add(E)) {
			t.Errorf("removed at the request's arrival plus E or later (%v after it), not the attempt's start plus E", at.Sub(arr.Add(E)))
		}
		if !at.Before(ans.Add(E)) {
			t.Errorf("removed at the answer's arrival plus E or later, not the attempt's start plus E")
		}
	}
}
