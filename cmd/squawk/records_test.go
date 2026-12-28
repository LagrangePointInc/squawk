package main

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"github.com/LagrangePointInc/squawk/internal/logline"
	"github.com/LagrangePointInc/squawk/internal/testauth"
)

// The process harness's schema check cannot pass vacuously: with one run's
// records stated (a start, an attempt and a stop), empty output fails and a
// run's output with its stop line removed fails; a test stating no record
// fails on any output; a test stating no line fails on any output that is
// not empty, a line or a blank line.
func TestProcessRecordsAreNotVacuous(t *testing.T) {
	now := time.Unix(1767225600, 0)
	var full, noStop bytes.Buffer
	for _, b := range []*bytes.Buffer{&full, &noStop} {
		lg := logline.New(b, func() time.Time { return now })
		lg.Start(time.Time{})
		lg.Attempt(logline.Attempt{HTTPStatus: 200, ExpiresIn: 300, NextAttempt: now.Add(3 * time.Minute), LastSuccess: now})
		if b == &full {
			lg.Stop(now)
		}
	}
	run := func(r *records) *records {
		r.expect(testauth.Exactly("start", 1), testauth.AtLeast("attempt", 1), testauth.Exactly("stop", 1))
		return r
	}
	fails := func(name string, r *records, out []byte) {
		t.Helper()
		rec := &testauth.Recorder{}
		r.check(rec, out)
		if len(rec.Failures) == 0 {
			t.Errorf("%s passed the process harness's check", name)
		}
	}
	rec := &testauth.Recorder{}
	run(&records{}).check(rec, full.Bytes())
	if len(rec.Failures) != 0 {
		t.Errorf("a run's output with its records stated fails: %v", rec.Failures)
	}
	fails("empty output, a run's records stated", run(&records{}), nil)
	fails("a run's output without its stop line, its records stated", run(&records{}), noStop.Bytes())
	fails("a run's output, no record stated", &records{}, full.Bytes())
	fails("empty output, no record stated", &records{}, nil)
	none := &records{}
	none.expectNoLines()
	fails("a run's output, no line stated", none, full.Bytes())
	rec = &testauth.Recorder{}
	none.check(rec, nil)
	if len(rec.Failures) != 0 {
		t.Errorf("empty output with no line stated fails: %v", rec.Failures)
	}
	// "No line" means no output at all: blank lines are output.
	for _, out := range []string{"\n", "\n\n", " \n"} {
		blank := &records{}
		blank.expectNoLines()
		fails(fmt.Sprintf("output %q, no line stated", out), blank, []byte(out))
	}
	rec = &testauth.Recorder{}
	empty := &records{}
	empty.expectNoLines()
	empty.check(rec, []byte{})
	if len(rec.Failures) != 0 {
		t.Errorf("empty (non-nil) output with no line stated fails: %v", rec.Failures)
	}
}
