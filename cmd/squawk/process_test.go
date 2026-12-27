package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"squawk/internal/logline"
	"squawk/internal/testauth"
)

var binary string

// TestMain builds the static binary the process tests run. Run with
// SQUAWK_TEST_LISTEN set, the test binary is instead the socket check's
// control child (listenChild).
func TestMain(m *testing.M) {
	if kind := os.Getenv("SQUAWK_TEST_LISTEN"); kind != "" {
		os.Exit(listenChild(kind))
	}
	dir, err := os.MkdirTemp("", "squawk-bin-")
	if err != nil {
		panic(err)
	}
	binary = filepath.Join(dir, "squawk")
	build := exec.Command("go", "build", "-trimpath", "-o", binary, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		_, _ = os.Stdout.Write(out)
		panic(err)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// proc is one process test's endpoint, files and canaries.
type proc struct {
	t       *testing.T
	canary  string
	env     map[string]string
	mu      sync.Mutex
	secrets []string
	handler atomic.Value // http.HandlerFunc
	dir     string
	stdout  *testauth.SyncBuffer
	recs    records // what the test's processes must have written
}

// records is what a process test states its output must hold: the records
// each kind of line must meet, or no line at all.
type records struct {
	mu      sync.Mutex
	stated  bool
	noLines bool
	wants   []testauth.Want
}

// expect states records the test's output must hold.
func (r *records) expect(w ...testauth.Want) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stated = true
	r.wants = append(r.wants, w...)
}

// expectNoLines states that the test's output holds no line at all.
func (r *records) expectNoLines() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stated, r.noLines = true, true
}

// check runs the schema check on out with the records stated. A test that
// states nothing fails: the check never passes on output nobody described.
func (r *records) check(t testauth.Reporter, out []byte) {
	t.Helper()
	r.mu.Lock()
	stated, noLines, wants := r.stated, r.noLines, append([]testauth.Want(nil), r.wants...)
	r.mu.Unlock()
	switch {
	case !stated:
		t.Errorf("the test states no record its processes' output must hold")
	case noLines:
		if len(wants) != 0 {
			t.Errorf("the test states both no line and %d records", len(wants))
		}
		// No line means no output at all: the raw output, not the parsed
		// lines, which skip blank ones.
		if len(out) != 0 {
			t.Errorf("a test stating no line wrote %d bytes of output", len(out))
		}
	default:
		testauth.CheckLines(t, out, wants...)
	}
}

func newProc(t *testing.T) *proc {
	t.Helper()
	p := &proc{t: t, canary: testauth.Canary(t), stdout: &testauth.SyncBuffer{}}
	auth := testauth.NewAuthority(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("X-Debug", p.canary)
		p.handler.Load().(http.HandlerFunc)(w, r)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{auth.ServerCert(t)}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	p.dir = filepath.Join(t.TempDir(), p.canary)
	for _, d := range []string{"assertion", "token", "state"} {
		if err := os.MkdirAll(filepath.Join(p.dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	bundle := filepath.Join(p.dir, "ca.pem")
	if err := os.WriteFile(bundle, auth.PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	p.env = map[string]string{
		"SQUAWK_TOKEN_ENDPOINT":    srv.URL + "/realms/" + p.canary + "/protocol/openid-connect/token",
		"SQUAWK_CA_BUNDLE":         bundle,
		"SQUAWK_EXPECTED_AUDIENCE": "https://issuer.example.com/realms/" + p.canary,
		"SQUAWK_EXPECTED_SUBJECT":  "system:serviceaccount:" + p.canary + ":app",
		"SQUAWK_ASSERTION_PATH":    filepath.Join(p.dir, "assertion", "token"),
		"SQUAWK_TOKEN_PATH":        filepath.Join(p.dir, "token", "token"),
		"SQUAWK_STATE_DIR":         filepath.Join(p.dir, "state"),
	}
	p.add(p.canary)
	for _, v := range p.env {
		p.add(v)
	}
	p.setHandler(p.success)
	p.writeAssertion(p.claims(p.env["SQUAWK_EXPECTED_AUDIENCE"]))
	t.Cleanup(func() {
		out := p.stdout.Bytes()
		testauth.CheckNoSecrets(t, "squawk's output", out, p.all())
		p.recs.check(t, out)
	})
	return p
}

func (p *proc) add(s string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.secrets = append(p.secrets, s)
}

func (p *proc) all() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.secrets...)
}

func (p *proc) setHandler(f http.HandlerFunc) { p.handler.Store(f) }

func (p *proc) success(w http.ResponseWriter, r *http.Request) {
	tok := "at." + testauth.Canary(p.t) + p.canary
	p.add(tok)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": tok, "expires_in": 300})
}

func (p *proc) claims(aud string) map[string]any {
	now := time.Now().Unix()
	return map[string]any{"aud": aud, "sub": p.env["SQUAWK_EXPECTED_SUBJECT"], "exp": now + 600, "iat": now, "x": p.canary}
}

func (p *proc) writeAssertion(c map[string]any) {
	tok := testauth.Assertion(p.t, c)
	p.add(tok)
	path := p.env["SQUAWK_ASSERTION_PATH"]
	if err := os.WriteFile(path+".new", []byte(tok+"\n"), 0o600); err != nil {
		p.t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		p.t.Fatal(err)
	}
}

func (p *proc) command(env map[string]string, args ...string) *exec.Cmd {
	cmd := exec.Command(binary, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	return cmd
}

// probe runs "squawk probe <kind>" and returns its exit code and output.
func (p *proc) probe(kind string) (int, string) {
	p.t.Helper()
	cmd := p.command(p.env, "probe", kind)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		p.t.Fatal(err)
	}
	testauth.CheckNoSecrets(p.t, "probe output", out.Bytes(), p.all())
	return code, out.String()
}

// listenChild is the socket check's control: it holds one listening socket
// of the given kind ("none": no socket), says "ready", and exits when its
// standard input closes.
func listenChild(kind string) int {
	var c io.Closer
	var err error
	switch kind {
	case "tcp":
		c, err = net.Listen("tcp", "127.0.0.1:0")
	case "udp":
		c, err = net.ListenPacket("udp", "127.0.0.1:0")
	case "unix":
		c, err = net.Listen("unix", os.Getenv("SQUAWK_TEST_SOCKET"))
	case "none":
	default:
		return 3
	}
	if err != nil {
		return 3
	}
	if c != nil {
		defer c.Close()
	}
	_, _ = os.Stdout.WriteString("ready\n")
	_, _ = io.Copy(io.Discard, os.Stdin)
	return 0
}

// errorReporter is what the socket assertion reports to: the test, or a
// testauth.Recorder in its controls.
type errorReporter interface {
	Errorf(format string, args ...any)
}

// socketSampler inspects the watched process's listening sockets every few
// milliseconds until finished. Every listening-socket check, the controls'
// included, goes through it and its check.
type socketSampler struct {
	inspect   func(int) (int, error)
	mu        sync.Mutex
	pid       int  // the watched process; 0: none
	exiting   bool // the watched process was told to exit
	samples   int
	listeners int
	errs      []string
	stop      chan struct{}
	done      chan struct{}
}

func startSocketSampler(inspect func(int) (int, error)) *socketSampler {
	s := &socketSampler{inspect: inspect, stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(s.done)
		for {
			select {
			case <-s.stop:
				return
			default:
			}
			s.sample()
			time.Sleep(5 * time.Millisecond)
		}
	}()
	return s
}

func (s *socketSampler) sample() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pid == 0 {
		return
	}
	n, err := s.inspect(s.pid)
	switch {
	case err == nil:
		s.samples++
		s.listeners += n
	case s.exiting:
		// The process was told to exit: a failed inspection is its exit, the
		// race this tolerates, and ends its watch.
		s.pid = 0
	default:
		s.errs = append(s.errs, err.Error())
	}
}

// watch points the sampler at pid (0: none). No inspection is in progress
// when it returns.
func (s *socketSampler) watch(pid int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pid, s.exiting = pid, false
}

// exit marks the watched process as told to exit.
func (s *socketSampler) exit() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.exiting = true
}

func (s *socketSampler) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.samples
}

func (s *socketSampler) finish() {
	close(s.stop)
	<-s.done
}

// check is the assertion: no failed inspection of a running process, at
// least min samples, and no listening socket in any of them.
func (s *socketSampler) check(t errorReporter, min int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.errs {
		t.Errorf("an inspection failed: %s", e)
	}
	if s.samples < min {
		t.Errorf("only %d socket samples", s.samples)
	}
	if s.listeners != 0 {
		t.Errorf("a listening socket was held in %d samples", s.listeners)
	}
}

func waitFor(d time.Duration, cond func() bool) bool {
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if cond() {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return cond()
}

// successLogged reports whether out holds a complete attempt line whose
// outcome is success (a line still being written does not count).
func successLogged(out []byte) bool {
	if i := bytes.LastIndexByte(out, '\n'); i >= 0 {
		out = out[:i]
	} else {
		return false
	}
	for _, b := range bytes.Split(out, []byte("\n")) {
		var l map[string]any
		if json.Unmarshal(b, &l) == nil && l["event"] == "attempt" && l["outcome"] == "success" {
			return true
		}
	}
	return false
}

// Items 10, 11, 12 and 14 through the binary: the start line's versions, the
// probe commands, no listening socket at any sample, and a clean exit on
// SIGTERM with the stop line last and only the token file left.
func TestProcessLifecycle(t *testing.T) {
	p := newProc(t)
	// Two runs: the first trades, the second fails its local check.
	p.recs.expect(testauth.Exactly("start", 2), testauth.Exactly("stop", 2),
		testauth.AtLeast("attempt/success", 1), testauth.AtLeast("attempt/failure", 1))
	if code, out := p.probe("startup"); code != 1 || out != "" {
		t.Errorf("startup before any run = %d %q, want 1 and no output", code, out)
	}
	cmd := p.command(p.env)
	var stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = p.stdout, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	sockets := startSocketSampler(listeningSockets)
	sockets.watch(cmd.Process.Pid)
	token := p.env["SQUAWK_TOKEN_PATH"]
	if !waitFor(10*time.Second, func() bool { _, err := os.Stat(token); return err == nil }) {
		t.Fatal("no token file")
	}
	// The runner writes the token file before it records the success in
	// its own volume, which the probes read, and writes the success line
	// only after that record (the runner's attempt): the probes are asked
	// once the line is out, not as soon as the file is.
	if !waitFor(10*time.Second, func() bool { return successLogged(p.stdout.Bytes()) }) {
		t.Fatal("no success line")
	}
	for _, k := range []string{"startup", "readiness", "liveness"} {
		if code, out := p.probe(k); code != 0 || out != "" {
			t.Errorf("%s = %d %q, want 0 and no output", k, code, out)
		}
	}
	// A wrong audience on disk: the line names the check; readiness, once
	// startup has passed, does not fall (H8, H14).
	p.writeAssertion(p.claims("https://issuer.example.com/realms/other"))
	p.setHandler(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) })
	// The loop re-trades only after the floor; restart it to attempt now.
	sockets.exit()
	_ = cmd.Process.Signal(syscall.SIGTERM)
	_ = cmd.Wait()
	cmd2 := p.command(p.env)
	cmd2.Stdout, cmd2.Stderr = p.stdout, &stderr
	if err := cmd2.Start(); err != nil {
		t.Fatal(err)
	}
	sockets.watch(cmd2.Process.Pid)
	waitFor(10*time.Second, func() bool { return strings.Contains(string(p.stdout.Bytes()), `"audience_mismatch"`) })
	if code, out := p.probe("readiness"); code != 0 || out != "" {
		t.Errorf("readiness with a wrong audience = %d %q, want 0 and no output", code, out)
	}
	// The restarted container is not held at startup: the pod's success is
	// recorded in squawk's own volume (H8).
	if code, out := p.probe("startup"); code != 0 || out != "" {
		t.Errorf("startup after a restart with a recorded success = %d %q, want 0 and no output", code, out)
	}
	if socketsSupported() {
		if n, err := listeningSockets(cmd2.Process.Pid); err != nil {
			t.Errorf("the second process's sockets could not be inspected: %v", err)
		} else if n != 0 {
			t.Errorf("the second process holds %d listening sockets", n)
		}
	}
	time.Sleep(200 * time.Millisecond)
	sockets.exit()
	if err := cmd2.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd2.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("exit after SIGTERM: %v", err)
		}
	case <-time.After(5 * time.Second):
		_ = cmd2.Process.Kill()
		t.Fatal("no exit within 5 s of SIGTERM")
	}
	sockets.finish()
	if stderr.Len() != 0 {
		t.Errorf("squawk wrote %d bytes to standard error", stderr.Len())
	}
	if socketsSupported() {
		sockets.check(t, 10)
	}
	lines := testauth.Lines(t, p.stdout.Bytes())
	if len(lines) < 4 {
		t.Fatalf("%d lines", len(lines))
	}
	first, last := lines[0], lines[len(lines)-1]
	if first["event"] != "start" || first["squawk_version"] != logline.SquawkVersion || first["contract_version"] != "1.1" || first["last_success"] != float64(0) {
		t.Errorf("first line %v", first)
	}
	if last["event"] != "stop" {
		t.Errorf("last line %v, want stop", last["event"])
	}
	entries, _ := os.ReadDir(filepath.Dir(token))
	if len(entries) != 1 || entries[0].Name() != "token" {
		t.Errorf("token directory holds %d entries after exit, want the token file only", len(entries))
	}
}

// The positive control for the socket check: a child process holding one
// listening socket of each kind goes through the same sampler and assertion
// as squawk's process, and must be rejected; a child holding none must not.
// And the check fails closed on what it cannot read.
func TestListeningSocketCheckPositiveControl(t *testing.T) {
	if !socketsSupported() {
		t.Skip("the listening-socket check reads /proc (Linux only); CI runs it")
	}
	t.Run("unreadable tables and descriptors", checkSocketCheckFailsClosed)
	for _, kind := range []string{"tcp", "udp", "unix", "none"} {
		t.Run(kind, func(t *testing.T) {
			dir, err := os.MkdirTemp("", "sq")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			child := exec.Command(os.Args[0])
			child.Env = []string{"SQUAWK_TEST_LISTEN=" + kind, "SQUAWK_TEST_SOCKET=" + filepath.Join(dir, "s")}
			stdin, err := child.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			stdout, err := child.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := child.Start(); err != nil {
				t.Fatal(err)
			}
			if line, err := bufio.NewReader(stdout).ReadString('\n'); err != nil || line != "ready\n" {
				_ = child.Process.Kill()
				_ = child.Wait()
				t.Fatalf("the control child did not start: %q %v", line, err)
			}
			sockets := startSocketSampler(listeningSockets)
			sockets.watch(child.Process.Pid)
			waitFor(5*time.Second, func() bool { return sockets.count() >= 10 })
			sockets.exit()
			_ = stdin.Close()
			if err := child.Wait(); err != nil {
				t.Errorf("the control child: %v", err)
			}
			sockets.finish()
			rec := &testauth.Recorder{}
			sockets.check(rec, 10)
			if kind == "none" {
				if len(rec.Failures) != 0 {
					t.Errorf("a child with no socket was rejected: %v", rec.Failures)
				}
				return
			}
			if sockets.listeners == 0 || len(rec.Failures) == 0 {
				t.Errorf("a child listening on %s was not rejected (%d samples)", kind, sockets.samples)
			}
		})
	}
}

// checkSocketCheckFailsClosed: an unreadable or missing table, or a
// descriptor that cannot be read, is an error, never a clean sample. The
// proc tree here is one made by the test.
func checkSocketCheckFailsClosed(t *testing.T) {
	const pid = 4242
	root := t.TempDir()
	base := filepath.Join(root, "4242")
	for _, d := range []string{"fd", "net"} {
		if err := os.MkdirAll(filepath.Join(base, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("socket:[777]", filepath.Join(base, "fd", "3")); err != nil {
		t.Fatal(err)
	}
	inet := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	tables := map[string]string{
		"tcp":  inet + "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 777 1 0000000000000000 100 0 0 10 0\n",
		"tcp6": inet, "udp": inet, "udp6": inet, "raw": inet, "raw6": inet,
		"unix": "Num       RefCount Protocol Flags    Type St Inode Path\n",
	}
	write := func() {
		for name, body := range tables {
			p := filepath.Join(base, "net", name)
			_ = os.Remove(p) // a table made unreadable is replaced, not rewritten
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	write()
	if n, err := listeningSocketsAt(root, pid); err != nil || n != 1 {
		t.Fatalf("the readable copy: %d, %v; want 1 listener", n, err)
	}
	if err := os.Remove(filepath.Join(base, "net", "udp6")); err != nil {
		t.Fatal(err)
	}
	if n, err := listeningSocketsAt(root, pid); err == nil {
		t.Errorf("a missing table gave a clean sample (%d)", n)
	}
	write()
	if os.Geteuid() != 0 {
		if err := os.Chmod(filepath.Join(base, "net", "tcp"), 0); err != nil {
			t.Fatal(err)
		}
		if n, err := listeningSocketsAt(root, pid); err == nil {
			t.Errorf("an unreadable table gave a clean sample (%d)", n)
		}
		write()
	}
	if err := os.WriteFile(filepath.Join(base, "fd", "4"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := listeningSocketsAt(root, pid); err == nil {
		t.Errorf("a descriptor that is not a link gave a clean sample (%d)", n)
	}
}

// The sampler fails closed: a failed inspection of a process that was not
// told to exit fails the assertion, even when enough others succeed.
func TestSocketSamplerRejectsInspectionErrors(t *testing.T) {
	var calls atomic.Int32
	sockets := startSocketSampler(func(int) (int, error) {
		if calls.Add(1)%2 == 0 {
			return 0, errors.New("unreadable")
		}
		return 0, nil
	})
	sockets.watch(1)
	waitFor(5*time.Second, func() bool { return sockets.count() >= 10 })
	sockets.finish()
	rec := &testauth.Recorder{}
	sockets.check(rec, 10)
	if len(rec.Failures) == 0 {
		t.Error("failed inspections were dropped and the samples passed")
	}
}

// A missing or malformed setting refuses the start: start line, then
// config_refused naming the item only, exit status 2.
func TestProcessConfigRefused(t *testing.T) {
	p := newProc(t)
	// Five refused starts: each a start and a config_refused line, nothing else.
	p.recs.expect(testauth.Exactly("start", 5), testauth.Exactly("config_refused", 5),
		testauth.Exactly("attempt", 0), testauth.Exactly("stop", 0))
	cases := []struct{ key, value, item string }{
		{"SQUAWK_TOKEN_ENDPOINT", "", "token_endpoint"},
		{"SQUAWK_TOKEN_ENDPOINT", "http://127.0.0.1:9/realms/" + p.canary, "token_endpoint"},
		{"SQUAWK_CA_BUNDLE", filepath.Join(p.dir, "absent-"+p.canary), "ca_bundle"},
		{"SQUAWK_EXPECTED_AUDIENCE", "x " + p.canary, "expected_audience"},
		{"SQUAWK_EXPECTED_SUBJECT", "", "expected_subject"},
	}
	for _, tc := range cases {
		env := map[string]string{}
		for k, v := range p.env {
			env[k] = v
		}
		env[tc.key] = tc.value
		p.add(tc.value)
		var out bytes.Buffer
		cmd := p.command(env)
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 2 {
			t.Errorf("%s: exit %v, want status 2", tc.item, err)
		}
		_, _ = p.stdout.Write(out.Bytes())
		lines := testauth.Lines(t, out.Bytes())
		if len(lines) != 2 || lines[0]["event"] != "start" || lines[1]["event"] != "config_refused" || lines[1]["config_item"] != tc.item {
			t.Errorf("%s: lines %v", tc.item, lines)
		}
	}
}

func TestProcessVersionAndUnknownCommands(t *testing.T) {
	p := newProc(t)
	// No loop runs: the sidecar's log holds no line.
	p.recs.expectNoLines()
	out, err := p.command(nil, "version").Output()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"squawk_version":"` + logline.SquawkVersion + `","contract_version":"1.1"}` + "\n"
	if string(out) != want {
		t.Errorf("version printed %q, want %q", out, want)
	}
	for _, args := range [][]string{{"probe"}, {"probe", "bogus"}, {"bogus"}, {"version", "x"}} {
		out, err := p.command(p.env, args...).CombinedOutput()
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 2 || len(out) != 0 {
			t.Errorf("%v: %v %q, want status 2 and no output", args, err, out)
		}
	}
}

// Items 10 and 17 through the binary, without the socket sampler: before any
// success the probes fail with at most a fixed code; after a success, a
// restarted container whose trades fail on a local check passes all three
// probes with no output (H8, H14), the line naming the check; the probes'
// output never reaches the sidecar's log.
func TestProcessProbes(t *testing.T) {
	p := newProc(t)
	// Two runs: the first trades, the second fails its local check.
	p.recs.expect(testauth.Exactly("start", 2), testauth.Exactly("stop", 2),
		testauth.AtLeast("attempt/success", 1), testauth.AtLeast("attempt/failure", 1))
	state := filepath.Join(p.env["SQUAWK_STATE_DIR"], "state.json")
	now := int64(1) // no probe asked here reads it
	planted := fmt.Sprintf(`{"last_success_ms":0,"token_expiry_ms":0,"fresh_until_ms":0,"last_tick_uptime_s":%d,"last_failure":"audience_mismatch"}`, now)
	if err := os.WriteFile(state, []byte(planted), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"startup", "readiness"} {
		if code, out := p.probe(k); code != 1 || out != "audience_mismatch\n" {
			t.Errorf("%s with no success and a local check failing = %d %q, want 1 audience_mismatch", k, code, out)
		}
	}
	if err := os.Remove(state); err != nil {
		t.Fatal(err)
	}
	run := func() *exec.Cmd {
		cmd := p.command(p.env)
		cmd.Stdout = p.stdout
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		return cmd
	}
	stop := func(cmd *exec.Cmd) {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("exit after SIGTERM: %v", err)
			}
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			t.Fatal("no exit within 5 s of SIGTERM")
		}
	}
	cmd := run()
	if !waitFor(10*time.Second, func() bool { return strings.Contains(string(p.stdout.Bytes()), `"outcome":"success"`) }) {
		t.Fatal("no success")
	}
	stop(cmd)
	p.writeAssertion(p.claims("https://issuer.example.com/realms/other"))
	p.setHandler(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) })
	cmd = run()
	if !waitFor(10*time.Second, func() bool { return strings.Contains(string(p.stdout.Bytes()), `"audience_mismatch"`) }) {
		t.Fatal("no audience_mismatch line")
	}
	for _, k := range []string{"startup", "readiness", "liveness"} {
		if code, out := p.probe(k); code != 0 || out != "" {
			t.Errorf("%s after a success with a local check failing = %d %q, want 0 and no output", k, code, out)
		}
	}
	stop(cmd)
	for _, m := range testauth.Lines(t, p.stdout.Bytes()) {
		if _, ok := m["event"]; !ok {
			t.Error("a line without an event in the sidecar's log")
		}
	}
	if strings.Contains(string(p.stdout.Bytes()), "audience_mismatch\n") {
		t.Error("a probe's output reached the sidecar's log")
	}
}
