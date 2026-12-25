package logline

import (
	"errors"
	"io"
	"os"
	"syscall"
)

// ExitNoOutput is the exit status when squawk cannot take its output for
// itself at start, or when the reader of its output is gone.
const ExitNoOutput = 3

// TakeOutput makes this package the process's only way out. It keeps a
// private copy of standard output for the log layer and points standard output
// and standard error, by descriptor, at the null device. The libraries squawk
// is built with, and the Go runtime, write there by number: debug output that
// an environment variable turns on, a complaint quoting what the endpoint
// sent, a crash's trace. Any of these can hold a token, a claim or a
// configuration value; from here on none has anywhere to go.
//
// It is the program's first act. It returns false, with both descriptors as
// they were or already at the null device, when it cannot do this: squawk then
// exits rather than run with an open way out.
func TakeOutput() (io.Writer, bool) { return takeOutput(os.DevNull) }

func takeOutput(null string) (io.Writer, bool) {
	n, err := os.OpenFile(null, os.O_WRONLY, 0)
	if err != nil {
		return nil, false
	}
	defer n.Close()
	// A plain file in the null device's place would keep what is written to it.
	if fi, err := n.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return nil, false
	}
	own, err := syscall.Dup(1)
	if err != nil {
		return nil, false
	}
	syscall.CloseOnExec(own)
	for _, fd := range []int{2, 1} {
		if redirect(int(n.Fd()), fd) != nil {
			_ = syscall.Close(own)
			return nil, false
		}
	}
	return &output{f: os.NewFile(uintptr(own), "output")}, true
}

// output is the private copy of standard output.
type output struct{ f *os.File }

// Write writes b. When the reader is gone it ends the process, as Go does for
// a program writing to its own standard output: squawk never goes on trading
// with its log line lost.
func (o *output) Write(b []byte) (int, error) {
	n, err := o.f.Write(b)
	if errors.Is(err, syscall.EPIPE) {
		os.Exit(ExitNoOutput)
	}
	return n, err
}
