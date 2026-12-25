package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"squawk/internal/testauth"
)

// The process's whole output is squawk's own closed line on standard output,
// whatever the libraries it is built with write (H9): standard error stays
// empty, under every debug setting an environment variable turns on, whatever
// the endpoint sends, and when the process crashes.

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

// Every debug setting that makes a library squawk uses write, over both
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

// What the Go runtime writes before the program's first statement no program
// can stop, and three of its own trace settings make it write then: package
// names, timings and counts, before squawk has read anything. Nothing else
// gets out, whatever else is set beside them.
func TestRuntimeTracesHoldNoData(t *testing.T) {
	for _, trace := range []string{"inittrace=1", "schedtrace=1", "gctrace=1"} {
		t.Run(trace, func(t *testing.T) {
			p := newProc(t)
			p.recs.expect(testauth.Exactly("start", 1), testauth.AtLeast("attempt/success", 1), testauth.Exactly("stop", 1))
			p.serveTLS(t, true, p.success)
			p.env["GODEBUG"] = trace + ",http2debug=2,netdns=2"
			errOut, _ := p.runs(t, syscall.SIGTERM)
			for _, l := range strings.Split(strings.TrimSuffix(errOut, "\n"), "\n") {
				if l != "" && !strings.HasPrefix(l, "init ") && !strings.HasPrefix(l, "SCHED ") && !strings.HasPrefix(l, "gc ") {
					t.Errorf("standard error holds a line that is not a runtime trace (%d bytes)", len(l))
					break
				}
			}
			testauth.CheckNoSecrets(t, "standard error", []byte(errOut), p.all())
		})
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
		if err == nil {
			t.Error("the process ended with status 0")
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
