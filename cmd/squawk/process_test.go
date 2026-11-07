package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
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

// TestMain builds the static binary the process tests run.
func TestMain(m *testing.M) {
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
		testauth.CheckLines(t, out)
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

// Items 10, 11, 12 and 14 through the binary: the start line's versions, the
// probe commands, no listening socket at any sample, and a clean exit on
// SIGTERM with the stop line last and only the token file left.
func TestProcessLifecycle(t *testing.T) {
	p := newProc(t)
	if code, out := p.probe("startup"); code != 1 || out != "" {
		t.Errorf("startup before any run = %d %q, want 1 and no output", code, out)
	}
	cmd := p.command(p.env)
	var stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = p.stdout, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var pid atomic.Int64
	pid.Store(int64(cmd.Process.Pid))
	stopSampling := make(chan struct{})
	var samples, listeners atomic.Int32
	sampled := make(chan struct{})
	go func() {
		defer close(sampled)
		for {
			select {
			case <-stopSampling:
				return
			default:
			}
			n, err := listeningSockets(int(pid.Load()))
			if err == nil {
				samples.Add(1)
				listeners.Add(int32(n))
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	token := p.env["SQUAWK_TOKEN_PATH"]
	if !waitFor(10*time.Second, func() bool { _, err := os.Stat(token); return err == nil }) {
		t.Fatal("no token file")
	}
	for _, k := range []string{"startup", "readiness", "liveness"} {
		if code, out := p.probe(k); code != 0 || out != "" {
			t.Errorf("%s = %d %q, want 0 and no output", k, code, out)
		}
	}
	// A wrong audience on disk: readiness fails with the check's code.
	p.writeAssertion(p.claims("https://issuer.example.com/realms/other"))
	p.setHandler(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) })
	// The loop re-trades only after the floor; restart it to attempt now.
	_ = cmd.Process.Signal(syscall.SIGTERM)
	_ = cmd.Wait()
	cmd2 := p.command(p.env)
	cmd2.Stdout, cmd2.Stderr = p.stdout, &stderr
	if err := cmd2.Start(); err != nil {
		t.Fatal(err)
	}
	pid.Store(int64(cmd2.Process.Pid))
	waitFor(10*time.Second, func() bool { return strings.Contains(string(p.stdout.Bytes()), `"audience_mismatch"`) })
	if code, out := p.probe("readiness"); code != 1 || out != "audience_mismatch\n" {
		t.Errorf("readiness with a wrong audience = %d %q", code, out)
	}
	if n, err := listeningSockets(int(pid.Load())); err == nil && n != 0 {
		t.Errorf("the second process holds %d listening sockets", n)
	}
	time.Sleep(200 * time.Millisecond)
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
	close(stopSampling)
	<-sampled
	if stderr.Len() != 0 {
		t.Errorf("squawk wrote %d bytes to standard error", stderr.Len())
	}
	if socketsSupported() {
		if samples.Load() < 10 {
			t.Errorf("only %d socket samples", samples.Load())
		}
		if listeners.Load() != 0 {
			t.Errorf("squawk held a listening socket in %d samples", listeners.Load())
		}
	}
	lines := testauth.Lines(t, p.stdout.Bytes())
	if len(lines) < 4 {
		t.Fatalf("%d lines", len(lines))
	}
	first, last := lines[0], lines[len(lines)-1]
	if first["event"] != "start" || first["squawk_version"] != logline.SquawkVersion || first["contract_version"] != "1.0" || first["last_success"] != "none" {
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

// The positive control for the socket check: this test process's own
// listener is found.
func TestListeningSocketCheckPositiveControl(t *testing.T) {
	if !socketsSupported() {
		t.Skip("the listening-socket check reads /proc (Linux only); CI runs it")
	}
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	n, err := listeningSockets(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("the check did not find this process's listening socket")
	}
}

// A missing or malformed setting refuses the start: start line, then
// config_refused naming the item only, exit status 2.
func TestProcessConfigRefused(t *testing.T) {
	p := newProc(t)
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
	out, err := p.command(nil, "version").Output()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"squawk_version":"` + logline.SquawkVersion + `","contract_version":"1.0"}` + "\n"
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
