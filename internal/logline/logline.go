// Package logline is squawk's only writer of output: the log line on standard
// output, the probes' codes and the version command.
//
// It cannot carry free text. Every field is a code from a closed set (a value
// of a struct type whose only instances are declared in this package), a
// number, or a timestamp squawk computes itself. There is no method that
// accepts a string, an error or a byte slice, so a token, a claim, a body, a
// header, a library error string or a configuration value has no way in.
package logline

import (
	"io"
	"strconv"
	"sync"
	"time"
)

// Versions reported in every line and by the version command.
const (
	SquawkVersion   = "0.2.0"
	ContractVersion = "1.1"
)

// ConfigItem names a platform-set value that is missing or malformed.
type ConfigItem struct{ c uint8 }

// The closed list of configuration items.
var (
	ConfigTokenEndpoint    = ConfigItem{1}
	ConfigCABundle         = ConfigItem{2}
	ConfigExpectedAudience = ConfigItem{3}
	ConfigExpectedSubject  = ConfigItem{4}
)

var configNames = [...]string{"", "token_endpoint", "ca_bundle", "expected_audience", "expected_subject"}

// Code returns the item's fixed name ("" for the zero value).
func (c ConfigItem) Code() string { return configNames[c.c] }

// FailureClass is the closed list of reasons an attempt failed. The zero
// value means no failure.
type FailureClass struct{ c uint8 }

// The closed list of failure classes.
var (
	NoFailure         = FailureClass{0}
	ClassNoTokenFile  = FailureClass{1}
	ClassTokenUnread  = FailureClass{2}
	ClassTokenExpired = FailureClass{3}
	ClassAudience     = FailureClass{4}
	ClassSubject      = FailureClass{5}
	ClassDNS          = FailureClass{6}
	ClassConnect      = FailureClass{7}
	ClassTimeout      = FailureClass{8}
	ClassTLS          = FailureClass{9}
	ClassHTTPError    = FailureClass{10}
	ClassBadResponse  = FailureClass{11}
	ClassWriteFailed  = FailureClass{12}
	failureClassCount = 13
)

var failureNames = [...]string{
	"", "no_token_file", "token_unreadable", "token_expired", "audience_mismatch",
	"subject_mismatch", "dns", "connect", "timeout", "tls", "http_error", "bad_response",
	"write_failed",
}

// Code returns the class's fixed name ("" for no failure).
func (f FailureClass) Code() string { return failureNames[f.c] }

// IsLocal reports whether the class is one of the local checks of the
// projected token (no file, unreadable, expired, audience, subject).
func (f FailureClass) IsLocal() bool { return f.c >= 1 && f.c <= 5 }

// FailureClassFromCode returns the class whose fixed name equals code, and
// false if there is none. The argument is compared, never kept.
func FailureClassFromCode(code string) (FailureClass, bool) {
	for i := 1; i < failureClassCount; i++ {
		if failureNames[i] == code {
			return FailureClass{uint8(i)}, true
		}
	}
	return NoFailure, false
}

// OAuthError is the closed list of OAuth error codes squawk reports: RFC 6749
// section 5.2's token-endpoint codes, server_error, temporarily_unavailable,
// and other. The zero value means absent.
type OAuthError struct{ c uint8 }

var oauthNames = [...]string{
	"", "invalid_request", "invalid_client", "invalid_grant", "unauthorized_client",
	"unsupported_grant_type", "invalid_scope", "server_error", "temporarily_unavailable",
	"other",
}

// OAuthOther is reported for any error answer whose code is not on the list.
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

// Attempt holds the fields of one trade attempt's line.
type Attempt struct {
	Failure     FailureClass // NoFailure on success
	HTTPStatus  int          // 0 when the endpoint did not answer
	OAuth       OAuthError   // zero unless the endpoint gave an error answer
	RetryCount  int          // consecutive failed attempts before this one
	ExpiresIn   int64        // seconds; written on success only
	NextAttempt time.Time
	LastSuccess time.Time // the pod's most recent success; zero before the first
}

// Logger writes one JSON record per line.
type Logger struct {
	mu  sync.Mutex
	w   io.Writer
	now func() time.Time
}

// New returns a Logger writing to w, stamping lines with now().
func New(w io.Writer, now func() time.Time) *Logger {
	if now == nil {
		now = time.Now
	}
	return &Logger{w: w, now: now}
}

// line builds a record. Only this file appends to it, and only the fixed
// names above, numbers and formatted timestamps.
type line struct{ b []byte }

func (l *line) str(key, val string) {
	l.b = append(l.b, ',', '"')
	l.b = append(l.b, key...)
	l.b = append(l.b, '"', ':', '"')
	l.b = append(l.b, val...)
	l.b = append(l.b, '"')
}

func (l *line) num(key string, n int64) {
	l.b = append(l.b, ',', '"')
	l.b = append(l.b, key...)
	l.b = append(l.b, '"', ':')
	l.b = strconv.AppendInt(l.b, n, 10)
}

// TimeLayout is the layout of every timestamp field.
const TimeLayout = "2006-01-02T15:04:05.000Z07:00"

func stamp(t time.Time) string { return t.UTC().Format(TimeLayout) }

// lastSuccess writes last_success: the Unix time in whole seconds (UTC) of
// the pod's most recent successful trade, or 0 before the first. Always a
// number, never a string.
func (l *line) lastSuccess(t time.Time) {
	var s int64
	if !t.IsZero() {
		s = t.Unix()
	}
	if s < 0 {
		s = 0
	}
	l.num("last_success", s)
}

func (lg *Logger) begin(event string) *line {
	l := &line{b: make([]byte, 0, 256)}
	l.b = append(l.b, `{"time":"`...)
	l.b = append(l.b, stamp(lg.now())...)
	l.b = append(l.b, '"')
	l.str("event", event)
	l.str("squawk_version", SquawkVersion)
	l.str("contract_version", ContractVersion)
	return l
}

func (lg *Logger) end(l *line) {
	l.b = append(l.b, '}', '\n')
	lg.mu.Lock()
	defer lg.mu.Unlock()
	_, _ = lg.w.Write(l.b)
}

// Start writes the start line.
func (lg *Logger) Start(lastSuccess time.Time) {
	l := lg.begin("start")
	l.lastSuccess(lastSuccess)
	lg.end(l)
}

// ConfigRefused writes the config_refused line. It names the item, never its
// value.
func (lg *Logger) ConfigRefused(item ConfigItem) {
	l := lg.begin("config_refused")
	l.str("config_item", item.Code())
	lg.end(l)
}

// Attempt writes one attempt line.
func (lg *Logger) Attempt(a Attempt) {
	l := lg.begin("attempt")
	if a.Failure == NoFailure {
		l.str("outcome", "success")
	} else {
		l.str("outcome", "failure")
		l.str("failure_class", a.Failure.Code())
	}
	if a.HTTPStatus > 0 {
		l.num("http_status", int64(a.HTTPStatus))
	}
	if a.Failure == ClassHTTPError && a.OAuth != (OAuthError{}) {
		l.str("oauth_error", a.OAuth.Code())
	}
	l.num("retry_count", int64(a.RetryCount))
	if a.Failure == NoFailure {
		l.num("expires_in", a.ExpiresIn)
	}
	l.str("next_attempt", stamp(a.NextAttempt))
	l.lastSuccess(a.LastSuccess)
	lg.end(l)
}

// TokenRemoved writes the token_removed line.
func (lg *Logger) TokenRemoved(lastSuccess time.Time) {
	l := lg.begin("token_removed")
	l.lastSuccess(lastSuccess)
	lg.end(l)
}

// Stop writes the stop line.
func (lg *Logger) Stop(lastSuccess time.Time) {
	l := lg.begin("stop")
	l.lastSuccess(lastSuccess)
	lg.end(l)
}

// WriteProbeCode writes a probe's output: the failure class's fixed name and
// a newline, or nothing for NoFailure.
func WriteProbeCode(w io.Writer, f FailureClass) {
	if f == NoFailure {
		return
	}
	_, _ = io.WriteString(w, f.Code()+"\n")
}

// WriteVersion writes the version command's single line.
func WriteVersion(w io.Writer) {
	_, _ = io.WriteString(w, `{"squawk_version":"`+SquawkVersion+`","contract_version":"`+ContractVersion+`"}`+"\n")
}
