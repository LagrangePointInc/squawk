package squawk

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

	"squawk/internal/logline"
)

const maxBodyLen = 64 << 10

// maxExpiresIn is the largest expires_in squawk accepts: the largest whole
// number of seconds a time.Duration holds. A larger value cannot be turned
// into a lifetime without wrapping, so its answer is a bad response.
const maxExpiresIn = int64(math.MaxInt64 / int64(time.Second))

// The request's three parameters (the only ones sent).
const (
	grantType           = "client_credentials"
	clientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

// tradeResult is the outcome of one request. Only token carries text from
// the endpoint, and it goes to the token file and nowhere else.
type tradeResult struct {
	token     string
	expiresIn int64
	failure   logline.FailureClass
	status    int
	oauth     logline.OAuthError
}

// newHTTPClient builds the client for the token endpoint: TLS verified
// against the mounted bundle only, TLS 1.2 or later, no proxy (environment
// proxy settings are ignored), no redirects followed, no connection reuse.
func newHTTPClient(roots *x509.CertPool, timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: timeout}
	tr := &http.Transport{
		Proxy:                  nil,
		DialContext:            dialer.DialContext,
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

// trade sends the one request the endpoint documents: a form POST of
// grant_type, client_assertion_type and client_assertion; no client_id, no
// secret, no Authorization header. check runs the assertion's local checks as
// of the moment it is called: when the body, which alone holds the assertion,
// is first read to be sent, with the connection already made, since the files'
// reads and the connection take time. An assertion that fails is not sent.
func trade(ctx context.Context, client *http.Client, endpoint, assertion string, check func() logline.FailureClass) tradeResult {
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
		return tradeResult{failure: logline.ClassConnect}
	}
	req.ContentLength, req.GetBody = int64(len(text)), body
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "squawk/"+logline.SquawkVersion)

	resp, err := client.Do(req)
	var held notSent
	if errors.As(err, &held) {
		return tradeResult{failure: held.failure}
	}
	if err != nil {
		return tradeResult{failure: classifyTransport(err)}
	}
	answer, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyLen+1))
	_ = resp.Body.Close()
	res := tradeResult{status: resp.StatusCode}
	// Whether the attempt's own bound ended before the answer did: then the
	// body was cut off, or what the transport gave raced the cut.
	cut := errors.Is(ctx.Err(), context.DeadlineExceeded) || isTimeout(err)
	// Any status but 200 is an answer already: the endpoint answered other than
	// success. A body that did not come to its end gives no reason, even when what
	// came of it reads as one.
	if resp.StatusCode != http.StatusOK {
		res.failure = logline.ClassHTTPError
		res.oauth = logline.OAuthOther
		if err == nil && !cut {
			res.oauth = oauthCode(answer)
		}
		return res
	}
	// A 200 answer squawk cannot use is a bad response; one that was cut off is
	// a timeout, with no status to report, as when no answer began.
	unusable := tradeResult{failure: logline.ClassBadResponse, status: res.status}
	if cut {
		unusable = tradeResult{failure: logline.ClassTimeout}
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
	res.token = *ok.AccessToken
	res.expiresIn = exp
	return res
}

// checkedBody is a request's body that runs check once, when it is first read,
// and gives nothing if that fails.
type checkedBody struct {
	text  io.Reader
	check func() logline.FailureClass
}

func (b *checkedBody) Read(p []byte) (int, error) {
	if b.check != nil {
		fc := b.check()
		if fc != logline.NoFailure {
			return 0, notSent{fc}
		}
		b.check = nil
	}
	return b.text.Read(p)
}

// notSent is the error of a request whose assertion failed its last check.
type notSent struct{ failure logline.FailureClass }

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
func oauthCode(body []byte) logline.OAuthError {
	var e struct {
		Error *string `json:"error"`
	}
	if len(body) > maxBodyLen || json.Unmarshal(body, &e) != nil || e.Error == nil {
		return logline.OAuthOther
	}
	return logline.OAuthErrorFromCode(*e.Error)
}

// classifyTransport turns a transport error into a class. The error itself,
// whose text may hold the URL, an address or a certificate's names, is
// dropped here.
func classifyTransport(err error) logline.FailureClass {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return logline.ClassDNS
	}
	var verr *tls.CertificateVerificationError
	var uae x509.UnknownAuthorityError
	var hne x509.HostnameError
	var cie x509.CertificateInvalidError
	var rhe tls.RecordHeaderError
	var ale tls.AlertError
	if errors.As(err, &verr) || errors.As(err, &uae) || errors.As(err, &hne) ||
		errors.As(err, &cie) || errors.As(err, &rhe) || errors.As(err, &ale) {
		return logline.ClassTLS
	}
	if isTimeout(err) {
		return logline.ClassTimeout
	}
	return logline.ClassConnect
}

func isTimeout(err error) bool {
	var nerr net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &nerr) && nerr.Timeout()
}
