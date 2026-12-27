package squawk

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

// H8: liveness counts by a clock that began with the machine and is never
// ahead of its uptime, which counts sleep as well; the wall clock is far ahead.
func TestClockIsTheMachines(t *testing.T) {
	got := readClock()
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		t.Fatal(err)
	}
	up, err := strconv.ParseFloat(strings.Fields(string(data))[0], 64)
	if err != nil {
		t.Fatal(err)
	}
	if got.Clock != "monotonic" || got.MS <= 0 || float64(got.MS) > up*1000+1000 {
		t.Errorf("the clock = %+v with an uptime of %v s", got, up)
	}
}
