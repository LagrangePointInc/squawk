// Package trade is squawk's one request, for any program: it trades a
// workload's own signed token (a Kubernetes service account token, say) for
// an access token at an OAuth 2.0 token endpoint. The grant is client
// credentials with a JWT as the client's assertion (RFC 7523, section 2.2),
// and the assertion alone says which client asks: no client_id, no secret,
// no Authorization header.
//
// An outcome other than a token is a code from a closed list, a status, what
// the caller's own check gave, and nothing else. The endpoint's text, a
// library's error, an address or a certificate's name has no way into a
// Result; only Token carries text from the endpoint, and the caller must keep
// it out of every output.
//
// That holds for what the package returns, not for what Go's own libraries
// write: net/http can write to standard error by itself, a token included when
// GODEBUG asks for it. squawk's program closes that way out for itself
// (internal/logline); another program must close its own.
//
// The standard library only.
package trade

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxBodyLen = 64 << 10

// maxExpiresIn is the largest expires_in accepted: the largest whole number
// of seconds a time.Duration holds. A larger value cannot be turned into a
// lifetime without wrapping, so its answer is a bad response.
const maxExpiresIn = int64(math.MaxInt64 / int64(time.Second))

// The request's three parameters (the only ones sent).
const (
	grantType           = "client_credentials"
	clientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

// Failure is the closed list of reasons a request brought no token. The zero
// value means it brought one.
type Failure struct{ c uint8 }

// The closed list of failures.
var (
	NoFailure   = Failure{0}
	DNS         = Failure{1} // the endpoint's name was not found
	Connect     = Failure{2} // no connection, or one that broke before an answer
	Timeout     = Failure{3} // no answer in time, or a 200 cut off by the caller's bound
	TLS         = Failure{4} // the endpoint's certificate or handshake was not accepted
	HTTPError   = Failure{5} // an answer whose status is not 200
	BadResponse = Failure{6} // a 200 that is no usable token answer
	Held        = Failure{7} // the caller's own check failed, and the assertion was not sent
)

var failureNames = [...]string{"", "dns", "connect", "timeout", "tls", "http_error", "bad_response", "held"}

// Code returns the failure's fixed name ("" for no failure).
func (f Failure) Code() string { return failureNames[f.c] }

// OAuthError is the closed list of OAuth error codes: RFC 6749 section 5.2's
// token-endpoint codes, server_error, temporarily_unavailable, and other. The
// zero value means absent.
type OAuthError struct{ c uint8 }

var oauthNames = [...]string{
	"", "invalid_request", "invalid_client", "invalid_grant", "unauthorized_client",
	"unsupported_grant_type", "invalid_scope", "server_error", "temporarily_unavailable",
	"other",
}

// OAuthOther stands for any error answer whose code is not on the list.
var OAuthOther = OAuthError{uint8(len(oauthNames) - 1)}

// OAuthErrorFromCode maps a code from an error answer to the closed list. The
// argument is compared with the list and never kept: an unlisted value
// becomes OAuthOther.
func OAuthErrorFromCode(code string) OAuthError {
	for i := 1; i < len(oauthNames)-1; i++ {
		if oauthNames[i] == code {
			return OAuthError{uint8(i)}
		}
	}
	return OAuthOther
}

// Code returns the error's fixed name ("" when absent).
func (o OAuthError) Code() string { return oauthNames[o.c] }

// Result is the outcome of one request.
type Result struct {
	Token     string // the access token; empty unless Failure is NoFailure
	ExpiresIn int64  // seconds, above 0 with a token
	Failure   Failure
	Status    int        // the answer's HTTP status; 0 when there was none in time
	OAuth     OAuthError // zero unless Failure is HTTPError; OAuthOther when no whole reason came
	Cut       bool       // the body with that reason did not come to its end: it broke off, or the caller's bound cut it off
	Check     error      // what the caller's check gave; nil unless Failure is Held
}

// NewHTTPClient builds the client for a token endpoint: TLS verified against
// roots only, TLS 1.2 or later, no proxy (environment proxy settings are
// ignored), no redirects followed, no connection reuse. Without roots (nil) no
// certificate is accepted and every request fails as TLS: the machine's own
// list is never taken in their place.
//
// connectTo, when it is not empty, is the one address ("192.0.2.1:443") every
// connection goes to, whatever host the URL names. That host is then not
// looked up, and the certificate is still checked for it. Give an IP address:
// a name in connectTo would be looked up.
func NewHTTPClient(roots *x509.CertPool, timeout time.Duration, connectTo string) *http.Client {
	if roots == nil {
		roots = x509.NewCertPool() // crypto/tls reads nil as the machine's own list
	}
	dialer := &net.Dialer{Timeout: timeout}
	dial := dialer.DialContext
	if connectTo != "" {
		dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, connectTo)
		}
	}
	tr := &http.Transport{
		Proxy:                  nil,
		DialContext:            dial,
		TLSClientConfig:        &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    timeout,
		ResponseHeaderTimeout:  timeout,
		DisableKeepAlives:      true,
		ForceAttemptHTTP2:      true,
		MaxResponseHeaderBytes: 64 << 10,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Do sends the one request the endpoint documents: a form POST of grant_type,
// client_assertion_type and client_assertion. userAgent is how the caller
// names itself to the endpoint.
//
// check, when it is not nil, is the caller's last look at the assertion, at its
// expiry for one. It is called when the body, which alone holds the assertion,
// is first read to be sent: the connection is made by then, and that takes
// time. When it gives an error the assertion is not sent, and the result is
// Held with that error. net/http may call it on another goroutine.
func Do(ctx context.Context, client *http.Client, endpoint, assertion, userAgent string, check func() error) Result {
	form := url.Values{}
	form.Set("grant_type", grantType)
	form.Set("client_assertion_type", clientAssertionType)
	form.Set("client_assertion", assertion)
	text := form.Encode()
	body := func() (io.ReadCloser, error) {
		return io.NopCloser(&checkedBody{text: strings.NewReader(text), check: check}), nil
	}
	first, _ := body()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, first)
	if err != nil {
		return Result{Failure: Connect}
	}
	req.ContentLength, req.GetBody = int64(len(text)), body
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)

	resp, err := client.Do(req)
	var held notSent
	if errors.As(err, &held) {
		return Result{Failure: Held, Check: held.check}
	}
	if err != nil {
		return Result{Failure: Classify(err)}
	}
	answer, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyLen+1))
	_ = resp.Body.Close()
	res := Result{Status: resp.StatusCode}
	// Whether the caller's own bound ended before the answer did: then the
	// body was cut off, or what the transport gave raced the cut.
	cut := errors.Is(ctx.Err(), context.DeadlineExceeded) || isTimeout(err)
	// Any status but 200 is an answer already: the endpoint answered other than
	// success. A reason that came whole counts whatever became of the rest, and
	// Cut says that the body did not come to its end.
	if resp.StatusCode != http.StatusOK {
		res.Failure = HTTPError
		res.OAuth = oauthCode(answer)
		res.Cut = err != nil || cut
		return res
	}
	// A 200 answer that cannot be used is a bad response; one that was cut off is
	// a timeout, with no status to report, as when no answer began.
	unusable := Result{Failure: BadResponse, Status: res.Status}
	if cut {
		unusable = Result{Failure: Timeout}
	}
	if err != nil || len(answer) > maxBodyLen {
		return unusable
	}
	var ok struct {
		AccessToken *string      `json:"access_token"`
		ExpiresIn   *json.Number `json:"expires_in"`
	}
	dec := json.NewDecoder(strings.NewReader(string(answer)))
	dec.UseNumber()
	if dec.Decode(&ok) != nil || ok.AccessToken == nil || ok.ExpiresIn == nil {
		return unusable
	}
	exp, err := ok.ExpiresIn.Int64()
	if err != nil || exp <= 0 || exp > maxExpiresIn || !printable(*ok.AccessToken) {
		return unusable
	}
	res.Token = *ok.AccessToken
	res.ExpiresIn = exp
	return res
}

// checkedBody is a request's body that runs check once, when it is first read,
// and gives nothing if that fails.
type checkedBody struct {
	text  io.Reader
	check func() error
}

func (b *checkedBody) Read(p []byte) (int, error) {
	if b.check != nil {
		if err := b.check(); err != nil {
			return 0, notSent{err}
		}
		b.check = nil
	}
	return b.text.Read(p)
}

// notSent is the error of a request whose assertion failed the caller's check.
type notSent struct{ check error }

func (notSent) Error() string { return "the assertion is not sent" }

func printable(s string) bool {
	if s == "" || len(s) > maxBodyLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// oauthCode maps an error answer's "error" member to the closed list; any
// other answer (not JSON, no member, an unlisted code) is "other".
func oauthCode(body []byte) OAuthError {
	var e struct {
		Error *string `json:"error"`
	}
	if len(body) > maxBodyLen || json.Unmarshal(body, &e) != nil || e.Error == nil {
		return OAuthOther
	}
	return OAuthErrorFromCode(*e.Error)
}

// Classify turns an error of a client made by NewHTTPClient into a Failure.
// The error itself, whose text may hold the URL, an address or a
// certificate's names, is dropped here.
func Classify(err error) Failure {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return DNS
	}
	var verr *tls.CertificateVerificationError
	var uae x509.UnknownAuthorityError
	var hne x509.HostnameError
	var cie x509.CertificateInvalidError
	var rhe tls.RecordHeaderError
	var ale tls.AlertError
	if errors.As(err, &verr) || errors.As(err, &uae) || errors.As(err, &hne) ||
		errors.As(err, &cie) || errors.As(err, &rhe) || errors.As(err, &ale) {
		return TLS
	}
	if isTimeout(err) {
		return Timeout
	}
	return Connect
}

func isTimeout(err error) bool {
	var nerr net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &nerr) && nerr.Timeout()
}
