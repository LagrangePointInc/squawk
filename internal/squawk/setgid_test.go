package squawk

import (
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

// Item 5: mode 0600 even under a group-owned setgid directory with an open
// umask (Linux semantics; macOS directories always pass their group down).
func TestSuccessUnderSetgidDirectory(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs Linux setgid-directory semantics; CI on Linux runs it")
	}
	h := newHarness(t)
	dir := filepath.Dir(h.cfg.Token)
	if err := os.Chmod(dir, os.ModeSetgid|0o777); err != nil {
		t.Fatal(err)
	}
	di, _ := os.Stat(dir)
	if di.Mode()&os.ModeSetgid == 0 {
		t.Fatal("the directory did not take the setgid bit")
	}
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	h.start(testPolicy())
	a := h.waitAttempts(1)
	want(t, "outcome", a[0]["outcome"], "success")
	fi, err := os.Stat(h.cfg.Token)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode() != 0o600 {
		t.Errorf("token file mode %v under a setgid directory, want -rw-------", fi.Mode())
	}
	if fi.Sys().(*syscall.Stat_t).Gid != di.Sys().(*syscall.Stat_t).Gid {
		t.Error("the token file did not take the directory's group (setgid not in effect)")
	}
}
