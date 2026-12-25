package logline

import (
	"os"
	"path/filepath"
	"testing"
)

// Without a real null device squawk does not take the output, and so does not
// run: a plain file in its place would keep what the libraries write. Neither
// refusal touches the process's descriptors (this test's own output is there).
func TestTakeOutputNeedsTheNullDevice(t *testing.T) {
	file := filepath.Join(t.TempDir(), "null")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, null := range []string{filepath.Join(t.TempDir(), "absent"), file} {
		before, err := os.Stdout.Stat()
		if err != nil {
			t.Fatal(err)
		}
		if w, ok := takeOutput(null); ok || w != nil {
			t.Error("the output was taken with no null device")
		}
		after, err := os.Stdout.Stat()
		if err != nil || !os.SameFile(before, after) {
			t.Error("a refusal changed standard output")
		}
	}
}
