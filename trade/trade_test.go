package trade_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/LagrangePointInc/squawk/internal/testauth"
	"github.com/LagrangePointInc/squawk/trade"
)

// Another program can use the package from outside: it gives its own name and
// one address to connect to, and the certificate is still checked for the
// URL's host. That host does not resolve, so a request that reaches the
// server went to the address alone.
func TestConnectToOneAddress(t *testing.T) {
	auth := testauth.NewAuthority(t)
	assertion, token := testauth.Canary(t), testauth.Canary(t)
	var agent string
	var form url.Values
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		agent = r.Header.Get("User-Agent")
		form, _ = url.ParseQuery(string(body))
		_, _ = io.WriteString(w, `{"access_token":"`+token+`","expires_in":300}`)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{auth.NamedCert(t, "sign-in.example.com")}}
	srv.StartTLS()
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(auth.PEM)
	c := trade.NewHTTPClient(roots, 5*time.Second, strings.TrimPrefix(srv.URL, "https://"))

	r := trade.Do(t.Context(), c, "https://sign-in.example.com/token", assertion, "another/1.0", nil)
	if r.Failure != trade.NoFailure || r.Token != token || r.ExpiresIn != 300 || r.Status != 200 {
		t.Fatalf("the trade failed: %s, status %d", r.Failure.Code(), r.Status)
	}
	if agent != "another/1.0" || form.Get("client_assertion") != assertion || len(form) != 3 {
		t.Error("the request is not the caller's own, or not the three parameters")
	}
	if r := trade.Do(t.Context(), c, "https://other.example.com/token", assertion, "another/1.0", nil); r.Failure != trade.TLS || r.Token != "" {
		t.Errorf("a certificate for another name: %q, want tls", r.Failure.Code())
	}
}

// The caller's own check has the last word: it is asked once the connection is
// made, and when it says no the assertion is not sent and the caller gets its
// own error back. A check that passes changes nothing.
func TestCheckBeforeSending(t *testing.T) {
	no := errors.New("run out")
	for _, http2 := range []bool{false, true} {
		for _, says := range []error{no, nil} {
			t.Run(fmt.Sprintf("HTTP/2 %v, the check says %v", http2, says), inBubble(func(t *testing.T) {
				auth := testauth.NewAuthority(t) // in here, since the bubble has its own clock
				roots := x509.NewCertPool()
				roots.AppendCertsFromPEM(auth.PEM)
				var connected atomic.Bool
				got := make(chan string, 4)
				srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					body, _ := io.ReadAll(r.Body)
					if says == nil && r.ContentLength != int64(len(body)) {
						t.Errorf("the body's length is given as %d, and it has %d", r.ContentLength, len(body))
					}
					got <- r.Proto + " " + string(body)
					_, _ = io.WriteString(w, `{"access_token":"t","expires_in":300}`)
				}))
				srv.Config.ErrorLog = log.New(io.Discard, "", 0)
				srv.EnableHTTP2 = http2
				srv.TLS = &tls.Config{
					Certificates: []tls.Certificate{auth.NamedCert(t, "sign-in.example.com")},
					GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
						connected.Store(true)
						return nil, nil
					},
				}
				srv.StartTLS()
				c := trade.NewHTTPClient(roots, 5*time.Second, strings.TrimPrefix(srv.URL, "https://"))
				var early atomic.Bool
				assertion := testauth.Canary(t)
				r := trade.Do(t.Context(), c, "https://sign-in.example.com/token", assertion, "another/1.0", func() error {
					early.Store(!connected.Load())
					return says
				})
				// The client keeps no connection, so with the listener closed too the
				// server reads each one to its end, and Wait returns once every
				// handler has ended. Close alone waits for no HTTP/2 handler.
				_ = srv.Listener.Close()
				synctest.Wait()
				srv.Close()
				close(got)
				sent := false
				for request := range got {
					sent = sent || strings.Contains(request, assertion)
					if http2 != strings.HasPrefix(request, "HTTP/2") {
						t.Errorf("the request came as %.8s", request)
					}
				}
				if early.Load() {
					t.Error("the check was asked before the connection was made")
				}
				if says != nil && (r != trade.Result{Failure: trade.Held, Check: no} || sent) {
					t.Errorf("a failed check: %q, its error %v, sent %v", r.Failure.Code(), r.Check, sent)
				}
				if says == nil && (r != trade.Result{Token: "t", ExpiresIn: 300, Status: 200} || !sent) {
					t.Errorf("a check that passes: %q, its error %v, sent %v", r.Failure.Code(), r.Check, sent)
				}
			}))
		}
	}
}

func inBubble(f func(*testing.T)) func(*testing.T) {
	return func(t *testing.T) { synctest.Test(t, f) }
}

// A reason that came whole is told, whatever became of the rest of the body,
// and Cut says whether the body came to its end. A part of one is no reason.
func TestReasonOfACutAnswer(t *testing.T) {
	auth := testauth.NewAuthority(t)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(auth.PEM)
	const whole, part = `{"error":"server_error"}`, `{"error":"server_err`
	for _, tc := range []struct {
		name, body, end, reason string
		cut                     bool
	}{
		{"a whole answer", whole, "", "server_error", false},
		{"the reason, then broken off", whole, "break", "server_error", true},
		{"the reason, then held open", whole, "hold", "server_error", true},
		{"part of the reason, broken off", part, "break", "other", true},
		{"part of the reason, held open", part, "hold", "other", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body) // or the server does not see that the client has gone
				if tc.end != "" {
					w.Header().Set("Content-Length", "1000")
				}
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, tc.body)
				if tc.end == "" {
					return
				}
				w.(http.Flusher).Flush()
				if tc.end == "hold" {
					<-r.Context().Done()
				}
				panic(http.ErrAbortHandler)
			}))
			srv.Config.ErrorLog = log.New(io.Discard, "", 0)
			srv.TLS = &tls.Config{Certificates: []tls.Certificate{auth.NamedCert(t, "sign-in.example.com")}}
			srv.StartTLS()
			defer srv.Close()
			c := trade.NewHTTPClient(roots, 5*time.Second, strings.TrimPrefix(srv.URL, "https://"))
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			r := trade.Do(ctx, c, "https://sign-in.example.com/token", testauth.Canary(t), "another/1.0", nil)
			if r != (trade.Result{Failure: trade.HTTPError, Status: 400, OAuth: trade.OAuthErrorFromCode(tc.reason), Cut: tc.cut}) {
				t.Errorf("%q, status %d, reason %q, cut %v", r.Failure.Code(), r.Status, r.OAuth.Code(), r.Cut)
			}
		})
	}
}

// A program that gives no roots trusts nobody. Go would take the machine's own
// list in their place, and here that list holds the endpoint's authority.
func TestNoRootsTrustNobody(t *testing.T) {
	auth := testauth.NewAuthority(t)
	list := filepath.Join(t.TempDir(), "list.pem")
	if err := os.WriteFile(list, auth.PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", list) // read once in a process: no other test here asks for the machine's list
	asked := false
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked = true
		_, _ = io.WriteString(w, `{"access_token":"t","expires_in":300}`)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{auth.NamedCert(t, "sign-in.example.com")}}
	srv.StartTLS()
	defer srv.Close()
	address := strings.TrimPrefix(srv.URL, "https://")

	c := trade.NewHTTPClient(nil, 5*time.Second, address)
	if r := trade.Do(t.Context(), c, "https://sign-in.example.com/token", testauth.Canary(t), "another/1.0", nil); r.Failure != trade.TLS || r.Token != "" || asked {
		t.Errorf("no roots: %q, asked %v, want tls and nobody asked", r.Failure.Code(), asked)
	}
	// The list does hold it: a client of Go's own that is given no roots gets in.
	own := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, address)
	}}}
	resp, err := own.Get("https://sign-in.example.com/token")
	if err != nil {
		t.Fatalf("the test shows nothing: the machine's list does not hold the authority: %v", err)
	}
	_ = resp.Body.Close()
}
