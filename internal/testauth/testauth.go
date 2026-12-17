// Package testauth is shared by squawk's tests only (the binary does not
// import it). It makes a throwaway certificate authority and server
// certificates at run time, unsigned test assertions, canary strings, and
// the checks every test applies to squawk's output.
package testauth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// Authority is a certificate authority made for one test.
type Authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	PEM  []byte // the authority's certificate, PEM-encoded
}

func serial(t testing.TB) *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// NewAuthority makes an authority.
func NewAuthority(t testing.TB) *Authority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial(t),
		Subject:               pkix.Name{CommonName: "test authority " + Canary(t)},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &Authority{cert: cert, key: key, PEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// ServerCert issues a server certificate for 127.0.0.1 and the given DNS
// names.
func (a *Authority) ServerCert(t testing.TB, dnsNames ...string) tls.Certificate {
	return a.issue(t, true, dnsNames)
}

// NamedCert issues a server certificate for the given DNS names only.
func (a *Authority) NamedCert(t testing.TB, dnsNames ...string) tls.Certificate {
	return a.issue(t, false, dnsNames)
}

func (a *Authority) issue(t testing.TB, withIP bool, dnsNames []string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(t),
		Subject:      pkix.Name{CommonName: "test server " + Canary(t)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	if withIP {
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &key.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// SelfSigned makes a self-signed server certificate for 127.0.0.1.
func SelfSigned(t testing.TB) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(t),
		Subject:      pkix.Name{CommonName: "self-signed " + Canary(t)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// Canary returns a fresh random marker string.
func Canary(t testing.TB) string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "cnry" + hex.EncodeToString(b)
}

// Assertion makes an unsigned test assertion (a JWT-shaped string with a
// random signature part) with the given claims. squawk never verifies the
// signature; the token endpoint does.
func Assertion(t testing.TB, claims map[string]any) string {
	t.Helper()
	enc := base64.RawURLEncoding
	h, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": Canary(t)})
	p, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	if _, err := rand.Read(sig); err != nil {
		t.Fatal(err)
	}
	return enc.EncodeToString(h) + "." + enc.EncodeToString(p) + "." + enc.EncodeToString(sig)
}

// Want is a record a scenario must produce: lines of one kind (an event,
// or "attempt/success" and "attempt/failure" for an attempt's outcome), at
// least Min of them and, when Max is not negative, at most Max.
type Want struct {
	Kind     string
	Min, Max int
}

// AtLeast wants at least n lines of kind.
func AtLeast(kind string, n int) Want { return Want{Kind: kind, Min: n, Max: -1} }

// Exactly wants exactly n lines of kind.
func Exactly(kind string, n int) Want { return Want{Kind: kind, Min: n, Max: n} }

// Reporter is the part of testing.TB the checks use, so a positive control
// can run a check against a recorder and see it fail.
type Reporter interface {
	Helper()
	Errorf(format string, args ...any)
}

// Recorder is a Reporter that records failures instead of failing a test.
type Recorder struct{ Failures []string }

// Helper does nothing.
func (r *Recorder) Helper() {}

// Errorf records a failure.
func (r *Recorder) Errorf(format string, args ...any) { r.Failures = append(r.Failures, format) }

// CheckNoSecrets fails if output holds any of secrets, or any piece of a
// dotted token (each part of eight characters or more).
func CheckNoSecrets(t Reporter, what string, output []byte, secrets []string) {
	t.Helper()
	for _, s := range secrets {
		if s == "" {
			continue
		}
		pieces := []string{s}
		if strings.Count(s, ".") == 2 {
			for _, p := range strings.Split(s, ".") {
				if len(p) >= 8 {
					pieces = append(pieces, p)
				}
			}
		}
		for _, p := range pieces {
			if bytes.Contains(output, []byte(p)) {
				t.Errorf("%s holds a planted secret or canary", what)
				return
			}
		}
	}
}

// The line kinds' fields, exactly (the log inventory's section 1).
var (
	baseFields = []string{"time", "event", "squawk_version", "contract_version"}
	kindFields = map[string][]string{
		"start":          {"last_success"},
		"config_refused": {"config_item"},
		"token_removed":  {"last_success"},
		"stop":           {"last_success"},
	}
	successFields = []string{"outcome", "http_status", "retry_count", "expires_in", "next_attempt", "last_success"}
	failureFields = []string{"outcome", "failure_class", "retry_count", "next_attempt", "last_success"}
	closedSets    = map[string]map[string]bool{
		"config_item":   set("token_endpoint", "ca_bundle", "expected_audience", "expected_subject"),
		"outcome":       set("success", "failure"),
		"failure_class": set("no_token_file", "token_unreadable", "token_expired", "audience_mismatch", "subject_mismatch", "dns", "connect", "timeout", "tls", "http_error", "bad_response", "write_failed"),
		"oauth_error":   set("invalid_request", "invalid_client", "invalid_grant", "unauthorized_client", "unsupported_grant_type", "invalid_scope", "server_error", "temporarily_unavailable", "other"),
		"event":         set("start", "config_refused", "attempt", "token_removed", "stop"),
	}
)

func set(xs ...string) map[string]bool {
	m := map[string]bool{}
	for _, x := range xs {
		m[x] = true
	}
	return m
}

// Lines parses output as one JSON object per line.
func Lines(t Reporter, output []byte) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, ln := range bytes.Split(bytes.TrimRight(output, "\n"), []byte("\n")) {
		if len(ln) == 0 {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal(ln, &m); err != nil {
			t.Errorf("a log line is not one JSON object")
			continue
		}
		out = append(out, m)
	}
	return out
}

// CheckLines fails unless every line has exactly its kind's fields, every
// coded field is from its closed list, and every number and timestamp has
// its form, and every record the scenario must produce (want) is met. It
// cannot pass vacuously: it fails on output with no line, when a stated
// record is missing or its count is wrong, and when no record is stated.
// Every caller states its records; a test whose output must hold no line
// checks that itself rather than calling this.
func CheckLines(t Reporter, output []byte, want ...Want) {
	t.Helper()
	raw := rawLines(output)
	lines := Lines(t, output)
	if len(want) == 0 {
		// Every caller states the records its scenario produces; a call
		// stating none fails, so no caller passes on output it did not
		// state (a test expecting no line counts the lines itself).
		t.Errorf("no record stated: the schema check does not pass without the records the output must hold")
	}
	if len(lines) == 0 {
		t.Errorf("no log line to check: the schema check does not pass on empty output")
	}
	count := map[string]int{}
	for _, m := range lines {
		ev, _ := m["event"].(string)
		count[ev]++
		if ev == "attempt" {
			if o, ok := m["outcome"].(string); ok {
				count[ev+"/"+o]++
			}
		}
	}
	for _, w := range want {
		if n := count[w.Kind]; n < w.Min || (w.Max >= 0 && n > w.Max) {
			if w.Max < 0 {
				t.Errorf("%d %s lines, want at least %d", n, w.Kind, w.Min)
			} else {
				t.Errorf("%d %s lines, want %d to %d", n, w.Kind, w.Min, w.Max)
			}
		}
	}
	for i, m := range lines {
		ev, _ := m["event"].(string)
		want := append([]string{}, baseFields...)
		switch {
		case ev == "attempt" && m["outcome"] == "success":
			want = append(want, successFields...)
		case ev == "attempt":
			want = append(want, failureFields...)
			if _, ok := m["http_status"]; ok {
				want = append(want, "http_status")
				if m["failure_class"] == "http_error" {
					want = append(want, "oauth_error")
				}
			}
		default:
			want = append(want, kindFields[ev]...)
		}
		var got []string
		for k := range m {
			got = append(got, k)
		}
		sort.Strings(got)
		sort.Strings(want)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("line %q has fields %v, want %v", ev, got, want)
		}
		for k, v := range m {
			switch k {
			case "squawk_version":
				if s, _ := v.(string); s == "" {
					t.Errorf("%s is empty", k)
				}
			case "contract_version":
				if s, _ := v.(string); s != "1.1" {
					t.Errorf("contract_version is not 1.1")
				}
			case "time", "next_attempt":
				s, _ := v.(string)
				if _, err := time.Parse("2006-01-02T15:04:05.000Z07:00", s); err != nil {
					t.Errorf("%s is not a timestamp", k)
				}
			case "last_success":
				// A whole number of seconds, 0 before the pod's first success:
				// never a string, never a fraction or an exponent.
				if !isWholeNumber(raw[i], k) {
					t.Errorf("last_success is not a whole number of seconds")
				}
			case "http_status", "retry_count", "expires_in":
				if _, ok := v.(float64); !ok {
					t.Errorf("%s is not a number", k)
				}
			default:
				s, _ := v.(string)
				if !closedSets[k][s] {
					t.Errorf("%s is not from its closed list", k)
				}
			}
		}
	}
}

// rawLines returns each non-empty line's fields as raw JSON, by line, in the
// order Lines returns them (a line that is not a JSON object gives nil).
func rawLines(output []byte) []map[string]json.RawMessage {
	var out []map[string]json.RawMessage
	for _, ln := range bytes.Split(bytes.TrimRight(output, "\n"), []byte("\n")) {
		if len(ln) == 0 {
			continue
		}
		var m map[string]json.RawMessage
		if json.Unmarshal(ln, &m) != nil {
			continue
		}
		out = append(out, m)
	}
	return out
}

// isWholeNumber reports whether field k of the raw line is a JSON number
// written as digits only (no sign, fraction or exponent).
func isWholeNumber(raw map[string]json.RawMessage, k string) bool {
	v, ok := raw[k]
	if !ok || len(v) == 0 || len(v) > 19 {
		return false
	}
	if len(v) > 1 && v[0] == '0' {
		return false
	}
	for _, c := range v {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// SyncBuffer is a bytes.Buffer safe for one writer and concurrent readers.
type SyncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

// Write appends p.
func (s *SyncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

// Bytes returns a copy of the contents.
func (s *SyncBuffer) Bytes() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.b.Bytes()...)
}
