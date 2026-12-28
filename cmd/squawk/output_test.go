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
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/LagrangePointInc/squawk/internal/logline"
	"github.com/LagrangePointInc/squawk/internal/testauth"
)

// The process's whole output is squawk's own closed line on standard output,
// whatever the libraries it is built with write (H9): standard error stays
// empty. Each test below shows it for the settings, the endpoint's faults or the
// crash it names.

// runs starts the binary, waits for its first attempt line, sends it sig and
// waits for its end. It returns its standard error and how it ended; its
// standard output goes to the test's, where the cleanup checks every line.
func (p *proc) runs(t *testing.T, sig syscall.Signal) (string, error) {
	t.Helper()
	cmd := p.command(p.env)
	out, errOut := &testauth.SyncBuffer{}, &testauth.SyncBuffer{}
	cmd.Stdout, cmd.Stderr = out, errOut
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if !waitFor(40*time.Second, func() bool { return bytes.Contains(out.Bytes(), []byte(`"event":"attempt"`)) }) {
		t.Error("no attempt line")
	}
	_ = cmd.Process.Signal(sig)
	err := cmd.Wait()
	_, _ = p.stdout.Write(out.Bytes())
	return string(errOut.Bytes()), err
}

// wantSilent fails unless errOut is empty, and names what it holds.
func (p *proc) wantSilent(t *testing.T, errOut string) {
	t.Helper()
	if errOut == "" {
		return
	}
	t.Errorf("standard error holds %d bytes, want none", len(errOut))
	testauth.CheckNoSecrets(t, "standard error", []byte(errOut), p.all())
}

// serveTLS points squawk at a fresh endpoint, by host name, over HTTP/2 or
// HTTP/1.1.
func (p *proc) serveTLS(t *testing.T, h2 bool, h http.HandlerFunc) {
	t.Helper()
	auth := testauth.NewAuthority(t)
	srv := httptest.NewUnstartedServer(h)
	srv.EnableHTTP2 = h2
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{auth.ServerCert(t, "localhost")}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	p.endpoint(t, auth, strings.Replace(srv.URL, "127.0.0.1", "localhost", 1))
}

func (p *proc) endpoint(t *testing.T, auth *testauth.Authority, base string) {
	t.Helper()
	if err := os.WriteFile(p.env["SQUAWK_CA_BUNDLE"], auth.PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	p.env["SQUAWK_TOKEN_ENDPOINT"] = base + "/realms/" + p.canary + "/protocol/openid-connect/token"
	p.add(p.env["SQUAWK_TOKEN_ENDPOINT"])
	p.add(strings.TrimPrefix(base, "https://"))
}

// The debug settings found to make a library squawk uses write, over both
// protocols. Each request is also checked: over HTTP/2, which a real endpoint
// speaks, it is H2's as it is over HTTP/1.1.
func TestNoDebugSettingWritesOutput(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		for _, debug := range []string{"", "http2debug=1", "http2debug=2", "netdns=2", "http2debug=2,netdns=go+2"} {
			proto := "HTTP/1.1"
			if h2 {
				proto = "HTTP/2.0"
			}
			t.Run(proto+" "+debug, func(t *testing.T) {
				p := newProc(t)
				p.recs.expect(testauth.Exactly("start", 1), testauth.AtLeast("attempt/success", 1),
					testauth.Exactly("attempt/failure", 0), testauth.Exactly("stop", 1))
				p.serveTLS(t, h2, func(w http.ResponseWriter, r *http.Request) {
					if r.Proto != proto {
						t.Errorf("the request came over %s, want %s", r.Proto, proto)
					}
					body, _ := io.ReadAll(r.Body)
					var names []string
					for _, kv := range strings.Split(string(body), "&") {
						name, _, _ := strings.Cut(kv, "=")
						names = append(names, name)
					}
					if got := strings.Join(names, ","); r.Method != http.MethodPost || got != "client_assertion,client_assertion_type,grant_type" {
						t.Errorf("request %s with parameters %s", r.Method, got)
					}
					if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.Header.Get("Authorization") != "" {
						t.Error("the request's headers are not H2's")
					}
					p.success(w, r)
				})
				if debug != "" {
					p.env["GODEBUG"] = debug
				}
				errOut, err := p.runs(t, syscall.SIGTERM)
				if err != nil {
					t.Errorf("exit after SIGTERM: %v", err)
				}
				p.wantSilent(t, errOut)
			})
		}
	}
}

// Go can write before the program's first statement, which no program can stop.
// The tests below take settings found to make this toolchain do it, one by one,
// and hold standard error to what each is known to write. They say nothing
// of a setting they do not name.

// trace is one form of a runtime trace's line, as the pieces the runtime
// writes one after the other. The output can be taken between two pieces, so
// the last line may stop there.
type trace []string

const (
	count = `[0-9]+`
	msec  = `[0-9]+(?:\.[0-9]+)?`
)

var traces = map[string]trace{
	"inittrace=1": {`init `, `(\S+)`, ` @`, msec, ` ms, `, msec, ` ms clock, `, count, ` bytes, `, count, ` allocs`},
	"schedtrace=1": {`SCHED `, count, `ms: gomaxprocs=`, count, ` idleprocs=`, count, ` threads=`, count, ` spinningthreads=`, count,
		` needspinning=`, count, ` idlethreads=`, count, ` runqueue=`, count, ` `, `\[ `, count, `(?: ` + count + `)*`, ` \]`,
		` schedticks=\[ `, `(?:` + count + ` )+`, `\]`},
}

// whole matches a full line; cut matches a line that stops between pieces.
func (tr trace) whole() *regexp.Regexp { return regexp.MustCompile(`^` + strings.Join(tr, "") + `$`) }

func (tr trace) cut() *regexp.Regexp {
	re := ""
	for i := len(tr) - 1; i >= 0; i-- {
		re = `(?:` + tr[i] + re + `)?`
	}
	return regexp.MustCompile(`^` + re + `$`)
}

// check returns what is wrong with a trace's output ("" for nothing): every
// line has the whole known form, and names a package of the binary's own.
func (tr trace) check(out string, packages map[string]bool) string {
	lines := strings.Split(out, "\n")
	for i, l := range lines {
		re := tr.whole()
		if i == len(lines)-1 {
			re = tr.cut()
		}
		m := re.FindStringSubmatch(l)
		if m == nil {
			return "a line is not of the trace's form"
		}
		if len(m) > 1 && m[1] != "" && !packages[m[1]] {
			return "a line names something that is no package of squawk's"
		}
	}
	return ""
}

// ownPackages lists the packages the binary is built from.
func ownPackages(t *testing.T) map[string]bool {
	t.Helper()
	cmd := exec.Command("go", "list", "-deps", ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	ps := map[string]bool{"main": true}
	for _, p := range strings.Fields(string(out)) {
		ps[p] = true
	}
	return ps
}

func TestRuntimeTracesHoldTheirFormOnly(t *testing.T) {
	packages := ownPackages(t)
	for name, tr := range traces {
		t.Run(name, func(t *testing.T) {
			p := newProc(t)
			p.recs.expect(testauth.AtLeast("start", 1), testauth.AtLeast("attempt/success", 1), testauth.AtLeast("stop", 1))
			p.serveTLS(t, true, p.success)
			p.env["GODEBUG"] = name + ",http2debug=2,netdns=2"
			// The scheduler's trace comes from a thread of its own, which can
			// be too late: the output is taken first. Run until it is not.
			errOut := ""
			for i := 0; i < 50 && errOut == ""; i++ {
				errOut, _ = p.runs(t, syscall.SIGTERM)
			}
			if errOut == "" {
				t.Error("the setting wrote nothing: the run proves nothing")
			}
			if wrong := tr.check(errOut, packages); wrong != "" {
				t.Error(wrong)
			}
			testauth.CheckNoSecrets(t, "standard error", []byte(errOut), p.all())
		})
	}
	// The check itself: anything beside a trace's own form fails it.
	const (
		initLine  = "init net/http @1.2 ms, 0.034 ms clock, 5 bytes, 6 allocs"
		schedLine = "SCHED 0ms: gomaxprocs=2 idleprocs=0 threads=4 spinningthreads=1 needspinning=0 idlethreads=0 runqueue=0 [ 1 0 ] schedticks=[ 0 0 ]"
	)
	for _, tc := range []struct {
		name, out string
		ok        bool
	}{
		{"inittrace=1", initLine + "\n", true},
		{"inittrace=1", initLine + "\ninit os @1", true},
		{"inittrace=1", "init secret @1.2 ms, 0.034 ms clock, 5 bytes, 6 allocs\n", false},
		{"inittrace=1", initLine + " secret\n", false},
		{"inittrace=1", "init net/http secret\n", false},
		{"inittrace=1", initLine + "\nsecret\n", false},
		{"inittrace=1", initLine + "\ninit os @1 secret", false},
		{"inittrace=1", initLine + "\ninit secret", false},
		{"inittrace=1", "init net/http @1\n", false}, // cut, and not the last
		{"schedtrace=1", schedLine + "\n", true},
		{"schedtrace=1", schedLine + "\nSCHED 1ms: gomaxprocs=2 idleprocs=", true},
		{"schedtrace=1", schedLine + "secret\n", false},
		{"schedtrace=1", "SCHED secret\n", false},
	} {
		if got := traces[tc.name].check(tc.out, packages) == ""; got != tc.ok {
			t.Errorf("the check on %q = %v, want %v", tc.out, got, tc.ok)
		}
	}
}

// A processor option the runtime does not know: it quotes the setting's own
// text, once or twice (its copy for the cryptography packages is not in every
// architecture's binary), and goes on.
func TestUnknownProcessorOptionQuotesTheSettingOnly(t *testing.T) {
	p := newProc(t)
	p.recs.expect(testauth.Exactly("start", 1), testauth.AtLeast("attempt/success", 1), testauth.Exactly("stop", 1))
	p.env["GODEBUG"] = "cpu.nosuch=zz,http2debug=2"
	errOut, _ := p.runs(t, syscall.SIGTERM)
	const says = `: value "zz" not supported for cpu option "nosuch"` + "\n"
	if errOut != "GODEBUG"+says && errOut != "GODEBUG"+says+"GODEBUG sys/cpu"+says {
		t.Errorf("standard error holds %d bytes, want the runtime's line or two on the setting", len(errOut))
	}
}

// Go's own self-tests, which one setting makes it name as they pass.
func TestSelfTestsWriteKnownNamesOnly(t *testing.T) {
	known := map[string]bool{"fips140: verified code+data": true}
	for _, n := range []string{"cSHAKE128", "SHA2-256", "SHA2-512", "HMAC-SHA2-256", "AES-CBC", "CTR_DRBG",
		"CounterKDF", "HKDF-SHA2-256", "TLSv1.2-SHA2-256", "TLSv1.3-SHA2-256"} {
		known["FIPS 140-3 self-test passed: "+n] = true
	}
	p := newProc(t)
	p.recs.expect(testauth.Exactly("start", 1), testauth.AtLeast("attempt/success", 1), testauth.Exactly("stop", 1))
	p.env["GODEBUG"] = "fips140=debug,http2debug=2"
	errOut, _ := p.runs(t, syscall.SIGTERM)
	if !strings.HasSuffix(errOut, "\n") {
		t.Errorf("standard error holds %d bytes and no whole line: the run proves nothing", len(errOut))
	}
	for _, l := range strings.Split(strings.TrimSuffix(errOut, "\n"), "\n") {
		if !known[l] {
			t.Errorf("standard error holds a line that names no self-test known (%d bytes)", len(l))
		}
	}
}

// module is squawk's own name in a stack.
const module = "github.com/LagrangePointInc/squawk"

var (
	stackHead  = regexp.MustCompile(`^(goroutine 1 \[running(, locked to thread)?\]|runtime stack):$`)
	stackFrame = regexp.MustCompile(`^((?:[A-Za-z0-9_.-]+/)*[a-z0-9_]+)\.[A-Za-z0-9_.()*]+\([0-9a-fx?, {}.]*\)$`)
	stackPlace = regexp.MustCompile(`^\t([A-Za-z0-9_./-]+)/[a-z0-9_]+\.(?:go|s):[0-9]+ \+0x[0-9a-f]+(?: fp=0x[0-9a-f]+ sp=0x[0-9a-f]+ pc=0x[0-9a-f]+)?$`)
)

// checkRefusal returns what is wrong with what Go wrote when it refused a
// setting ("" for nothing): its message, exactly, then lines of one stack and
// nothing else, none of them squawk's. It holds what is written, no more: a
// stack can be cut short, so this does not show how far the process had come.
func checkRefusal(out, says string, packages map[string]bool) string {
	stack, ok := strings.CutPrefix(out, says+"\n\n")
	if !ok {
		return "it does not begin with Go's message on the setting"
	}
	lines := strings.Split(strings.TrimSuffix(stack, "\n"), "\n")
	if !stackHead.MatchString(lines[0]) {
		return "no stack of the main goroutine or the runtime follows the message"
	}
	if len(lines) < 3 || len(lines)%2 != 1 {
		return "there is no stack, or half a frame"
	}
	for i := 1; i < len(lines); i += 2 {
		frame, place := stackFrame.FindStringSubmatch(lines[i]), stackPlace.FindStringSubmatch(lines[i+1])
		if frame == nil || place == nil {
			return "a line is not of a stack's form"
		}
		if frame[1] == "main" || strings.HasPrefix(frame[1], module+"/") {
			return "a frame is squawk's"
		}
		if !packages[frame[1]] || place[1] != frame[1] {
			return "a frame names something that is no package of Go's in the binary"
		}
	}
	return ""
}

// markedBinary builds squawk with one statement put before main's first: it
// writes the mark to descriptor 3, which the test hands the process. The source
// is changed for this build only, through the go command's overlay. If the mark
// cannot be written whole, the process ends there with status 9, which Go gives
// to nothing, so that a failed write is never taken for a main not reached.
const (
	mark     = "begun"
	unmarked = 9
)

func markedBinary(t *testing.T) string {
	t.Helper()
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	const main = "\nfunc main() {\n"
	if bytes.Count(src, []byte(main)) != 1 {
		t.Fatal("main.go has no one main to mark")
	}
	dir := t.TempDir()
	marked := filepath.Join(dir, "main.go")
	src = bytes.Replace(src, []byte(main), []byte(main+fmt.Sprintf("\tif n, err := syscall.Write(3, []byte(%q)); n != %d || err != nil {\n\t\tos.Exit(%d)\n\t}\n", mark, len(mark), unmarked)), 1)
	if err := os.WriteFile(marked, src, 0o600); err != nil {
		t.Fatal(err)
	}
	real, err := filepath.Abs("main.go")
	if err != nil {
		t.Fatal(err)
	}
	overlay, err := json.Marshal(map[string]map[string]string{"Replace": {real: marked}})
	if err != nil {
		t.Fatal(err)
	}
	file, bin := filepath.Join(dir, "overlay.json"), filepath.Join(dir, "squawk")
	if err := os.WriteFile(file, overlay, 0o600); err != nil {
		t.Fatal(err)
	}
	build := exec.Command("go", "build", "-trimpath", "-overlay", file, "-o", bin, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return bin
}

// runMarked runs the marked binary's version command under one setting, and
// returns what it left on descriptor 3 and how it ended.
func runMarked(t *testing.T, bin, name, value string) (string, error) {
	t.Helper()
	left, err := os.Create(filepath.Join(t.TempDir(), "mark"))
	if err != nil {
		t.Fatal(err)
	}
	defer left.Close()
	return runMarkedTo(t, bin, name, value, left)
}

func runMarkedTo(t *testing.T, bin, name, value string, left *os.File) (string, error) {
	t.Helper()
	cmd := exec.Command(bin, "version")
	cmd.Env = []string{name + "=" + value}
	cmd.ExtraFiles = []*os.File{left}
	ended := cmd.Run()
	got, err := os.ReadFile(left.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(got), ended
}

// A setting that Go refuses stops the process with status 2 and Go's message on
// it, before main's first statement: the same source, with a mark put before
// that statement, leaves none. The controls leave it: a setting Go takes, and
// one it complains of and goes on. The last control cannot write it, and ends
// with a status that no refused case takes.
func TestRefusedSettingStopsGoItself(t *testing.T) {
	packages, marked := ownPackages(t), markedBinary(t)
	for _, value := range []string{"http2debug=2", "cpu.nosuch=zz"} {
		if got, err := runMarked(t, marked, "GODEBUG", value); got != mark || err != nil {
			t.Errorf("control %s: mark %q, ended with %v; want the mark and status 0", value, got, err)
		}
	}
	unwritable, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer unwritable.Close()
	var noMark *exec.ExitError
	if got, err := runMarkedTo(t, marked, "GODEBUG", "http2debug=2", unwritable); got != "" || !errors.As(err, &noMark) || noMark.ExitCode() != unmarked {
		t.Errorf("control without a mark: mark %q, ended with %v; want no mark and status %d", got, err, unmarked)
	}
	removed := func(name, value, since string) [3]string {
		return [3]string{"GODEBUG", name + "=" + value, `fatal error: removed GODEBUG "` + name + `" set to old value "` + value +
			`" in environment (https://go.dev/doc/godebug#go-` + since + `)`}
	}
	for _, tc := range [][3]string{
		{"GODEBUG", "fips140=zz", "panic: fips140: unknown GODEBUG setting fips140=zz"},
		{"GODEBUG", "tlskex=zz", "panic: crypto/tls: unknown GODEBUG setting tlskex=zz"},
		{"GODEBUG", "tlsauth=zz", "panic: crypto/tls: unknown GODEBUG setting tlsauth=zz"},
		{"GODEBUG", "cgocheck=2", "fatal error: cgocheck > 1 mode is no longer supported at runtime. Use GOEXPERIMENT=cgocheck2 at build time instead.\nruntime: panic before malloc heap initialized"},
		removed("asynctimerchan", "1", "127"), removed("gotypesalias", "0", "127"), removed("tls10server", "1", "127"),
		removed("tls3des", "1", "127"), removed("tlskyber", "0", "124"), removed("tlsrsakex", "1", "127"),
		removed("tlsunsafeekm", "1", "127"), removed("x509keypairleaf", "0", "127"), removed("x509sha1", "1", "124"),
		{"GOMEMLIMIT", "zz", "GOMEMLIMIT=zz\nfatal error: malformed GOMEMLIMIT; see `go doc runtime/debug.SetMemoryLimit`"},
	} {
		t.Run(tc[0]+"="+tc[1], func(t *testing.T) {
			p := newProc(t)
			p.recs.expectNoLines()
			p.env[tc[0]] = tc[1]
			cmd := p.command(p.env)
			var out, errOut bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &errOut
			var ee *exec.ExitError
			if err := cmd.Run(); !errors.As(err, &ee) || ee.ExitCode() != 2 {
				t.Errorf("ended with %v, want status 2", err)
			}
			if out.Len() != 0 {
				t.Errorf("standard output holds %d bytes, want none", out.Len())
			}
			if wrong := checkRefusal(errOut.String(), tc[2], packages); wrong != "" {
				t.Errorf("standard error (%d bytes): %s", errOut.Len(), wrong)
			}
			testauth.CheckNoSecrets(t, "standard error", errOut.Bytes(), p.all())
			if got, err := runMarked(t, marked, tc[0], tc[1]); got != "" || !errors.As(err, &ee) || ee.ExitCode() != 2 {
				t.Errorf("the marked binary: mark %q, ended with %v; want no mark and status 2", got, err)
			}
		})
	}
	// The check of what is written, itself.
	const (
		says  = "panic: x"
		head  = says + "\n\ngoroutine 1 [running]:\n"
		inGo  = "crypto/tls.init()\n\tcrypto/tls/policy.go:22 +0x296\n"
		begun = "main.main()\n\tmain/main.go:30 +0x1d\n"
	)
	for _, tc := range []struct {
		out string
		ok  bool
	}{
		{head + inGo, true},
		{"", false},
		{says + "\n", false},
		{head, false},
		{head + inGo + begun, false},
		{head + module + "/internal/logline.TakeOutput()\n\t" + module + "/internal/logline/output.go:27 +0x1\n", false},
		{head + inGo + "secret\n", false},
		{head + "secret.init()\n\tsecret/policy.go:22 +0x296\n", false},
		{head + "crypto/tls.init(secret)\n\tcrypto/tls/policy.go:22 +0x296\n", false},
		{head + "crypto/tls.init()\n\tcrypto/tls/policy.go:22 +0x296 secret\n", false},
		{says + " secret\n\ngoroutine 1 [running]:\n" + inGo, false},
		{says + "\n\ngoroutine 7 [running]:\n" + inGo, false},
	} {
		if got := checkRefusal(tc.out, says, packages) == ""; got != tc.ok {
			t.Errorf("the check on %q = %v, want %v", tc.out, got, tc.ok)
		}
	}
}

// A crash leaves no trace on standard error. SIGQUIT is the runtime's own
// crash with a trace of every goroutine. What stays visible is the exit
// status, 2, with no stop line.
func TestCrashWritesNoTrace(t *testing.T) {
	p := newProc(t)
	p.recs.expect(testauth.Exactly("start", 1), testauth.AtLeast("attempt/success", 1), testauth.Exactly("stop", 0))
	errOut, err := p.runs(t, syscall.SIGQUIT)
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 2 {
		t.Errorf("the crash ended with %v, want status 2", err)
	}
	p.wantSilent(t, errOut)
}

// An HTTP/2 endpoint that answers with a body before any header: the library
// complains with no setting at all. This one is certain on every run.
func TestProtocolErrorWritesNothing(t *testing.T) {
	p := newProc(t)
	p.recs.expect(testauth.Exactly("start", 1), testauth.AtLeast("attempt/failure", 1),
		testauth.Exactly("attempt/success", 0), testauth.Exactly("stop", 1))
	auth := testauth.NewAuthority(t)
	p.rawTLS(t, auth, &tls.Config{Certificates: []tls.Certificate{auth.ServerCert(t)}, NextProtos: []string{"h2"}}, func(s *tls.Conn, _ *coalesce) {
		r := bufio.NewReader(s)
		if _, err := io.CopyN(io.Discard, r, int64(len("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))); err != nil {
			return
		}
		_, _ = s.Write([]byte{0, 0, 0, 4, 0, 0, 0, 0, 0}) // empty SETTINGS
		for {
			head := make([]byte, 9)
			if _, err := io.ReadFull(r, head); err != nil {
				return
			}
			n := int64(head[0])<<16 | int64(head[1])<<8 | int64(head[2])
			if _, err := io.CopyN(io.Discard, r, n); err != nil {
				return
			}
			if head[3] == 1 { // HEADERS: answer its stream with DATA
				frame := append([]byte{0, 0, byte(len(p.canary)), 0, 0}, head[5:]...)
				_, _ = s.Write(append(frame, p.canary...))
			}
		}
	})
	errOut, _ := p.runs(t, syscall.SIGTERM)
	p.wantSilent(t, errOut)
}

// An endpoint whose first bytes come before squawk's request: the library
// quotes them, with no setting at all, when it reads them first. That is a
// race, so it is run many times, and may still miss a fault that the test
// above cannot.
func TestUnsolicitedBytesWriteNothing(t *testing.T) {
	p := newProc(t)
	p.recs.expect(testauth.AtLeast("start", 1), testauth.AtLeast("attempt/failure", 1),
		testauth.Exactly("attempt/success", 0), testauth.AtLeast("stop", 1))
	auth := testauth.NewAuthority(t)
	// Under TLS 1.2 the server's Finished is the handshake's last message, so
	// the bytes after it can arrive with it.
	p.rawTLS(t, auth, &tls.Config{Certificates: []tls.Certificate{auth.ServerCert(t)}, MaxVersion: tls.VersionTLS12}, func(s *tls.Conn, c *coalesce) {
		_, _ = s.Write([]byte("free text " + p.canary + "\r\n"))
		c.flush()
		time.Sleep(300 * time.Millisecond)
	})
	for i := 0; i < 40; i++ {
		if errOut, _ := p.runs(t, syscall.SIGTERM); errOut != "" {
			t.Logf("run %d", i)
			p.wantSilent(t, errOut)
			return
		}
	}
}

// A reader that goes away ends the process: squawk does not trade on with its
// log line lost.
func TestLostReaderEndsTheProcess(t *testing.T) {
	p := newProc(t)
	p.recs.expectNoLines() // the reader keeps what it reads to itself
	cmd := p.command(p.env)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout = w
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != logline.ExitNoOutput {
			t.Errorf("the process ended with %v, want status %d", err, logline.ExitNoOutput)
		}
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		t.Error("the process runs on with no reader")
	}
}

// coalesce holds writes until the next read or flush, so the handshake's last
// message and what follows it leave together.
type coalesce struct {
	net.Conn
	mu  sync.Mutex
	buf []byte
}

func (c *coalesce) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.buf = append(c.buf, b...)
	return len(b), nil
}

func (c *coalesce) flush() {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, _ = c.Conn.Write(c.buf)
	c.buf = nil
}

func (c *coalesce) Read(b []byte) (int, error) {
	c.flush()
	return c.Conn.Read(b)
}

// rawTLS points squawk at an endpoint that speaks TLS and then whatever serve
// does.
func (p *proc) rawTLS(t *testing.T, auth *testauth.Authority, conf *tls.Config, serve func(*tls.Conn, *coalesce)) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				c := &coalesce{Conn: conn}
				s := tls.Server(c, conf)
				if s.Handshake() == nil {
					serve(s, c)
				}
			}()
		}
	}()
	p.endpoint(t, auth, "https://"+ln.Addr().String())
}
