package squawk

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

// H8: what liveness counts by is the machine's uptime, not its clock: it
// agrees with the kernel's own file to the second.
func TestUptimeIsTheMachines(t *testing.T) {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		t.Fatal(err)
	}
	before, err := strconv.ParseFloat(strings.Fields(string(data))[0], 64)
	if err != nil {
		t.Fatal(err)
	}
	if got := float64(uptime()); got < before-1 || got > before+10 {
		t.Errorf("uptime = %v s, the kernel says %v s", got, before)
	}
}
