// Command squawk is the sidecar. With no argument, or "run", it runs the
// refresh loop; "probe startup|readiness|liveness" runs one exec probe;
// "version" prints the versions.
package main

import (
	"context"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/LagrangePointInc/squawk/internal/logline"
	"github.com/LagrangePointInc/squawk/internal/squawk"
)

// Exit codes, beside logline.ExitNoOutput. A crash exits with Go's status, 2
// as well, and leaves no text: a run that ends in 2 with no config_refused line
// crashed.
const (
	exitOK      = 0
	exitFail    = 1 // a probe failed
	exitRefused = 2 // a refused start or an unknown command
)

func main() {
	// First, before anything else can write: the log layer takes the output,
	// and nothing else in the process has one (logline.TakeOutput).
	out, ok := logline.TakeOutput()
	if !ok {
		os.Exit(logline.ExitNoOutput)
	}
	os.Exit(run(os.Args[1:], out))
}

func run(args []string, out io.Writer) int {
	cmd := "run"
	if len(args) > 0 {
		cmd = args[0]
	}
	switch {
	case cmd == "run" && len(args) <= 1:
		return runSidecar(out)
	case cmd == "probe" && len(args) == 2:
		p, ok := squawk.ProbeFromName(args[1])
		if !ok {
			return exitRefused
		}
		pass, code := squawk.Check(p, squawk.PathsFromEnv(os.Getenv), squawk.DefaultPolicy, time.Now())
		if pass {
			return exitOK
		}
		logline.WriteProbeCode(out, code)
		return exitFail
	case cmd == "version" && len(args) == 1:
		logline.WriteVersion(out)
		return exitOK
	}
	return exitRefused
}

func runSidecar(out io.Writer) int {
	log := logline.New(out, time.Now)
	log.Start(squawk.LastSuccessFromState(squawk.PathsFromEnv(os.Getenv).StateDir))
	cfg, item, ok := squawk.LoadConfig(os.Getenv)
	if !ok {
		log.ConfigRefused(item)
		return exitRefused
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	r := &squawk.Runner{Cfg: cfg, Policy: squawk.DefaultPolicy, Log: log}
	r.Run(ctx)
	return exitOK
}
