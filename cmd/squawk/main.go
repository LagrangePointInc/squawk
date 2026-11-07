// Command squawk is the sidecar. With no argument, or "run", it runs the
// refresh loop; "probe startup|readiness|liveness" runs one exec probe;
// "version" prints the versions.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"time"

	"squawk/internal/logline"
	"squawk/internal/squawk"
)

// Exit codes.
const (
	exitOK      = 0
	exitFail    = 1 // a probe failed
	exitRefused = 2 // a refused start or an unknown command
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	cmd := "run"
	if len(args) > 0 {
		cmd = args[0]
	}
	switch {
	case cmd == "run" && len(args) <= 1:
		return runSidecar()
	case cmd == "probe" && len(args) == 2:
		p, ok := squawk.ProbeFromName(args[1])
		if !ok {
			return exitRefused
		}
		pass, code := squawk.Check(p, squawk.PathsFromEnv(os.Getenv), squawk.DefaultPolicy, time.Now())
		if pass {
			return exitOK
		}
		logline.WriteProbeCode(os.Stdout, code)
		return exitFail
	case cmd == "version" && len(args) == 1:
		logline.WriteVersion(os.Stdout)
		return exitOK
	}
	return exitRefused
}

func runSidecar() int {
	log := logline.New(os.Stdout, time.Now)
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
