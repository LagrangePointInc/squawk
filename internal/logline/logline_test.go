package logline

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestClosedLists(t *testing.T) {
	for i := 1; i < failureClassCount; i++ {
		f := FailureClass{uint8(i)}
		got, ok := FailureClassFromCode(f.Code())
		if !ok || got != f {
			t.Errorf("class %d does not round-trip", i)
		}
	}
	if _, ok := FailureClassFromCode("anything else"); ok {
		t.Error("an unlisted class code was accepted")
	}
	if OAuthErrorFromCode("invalid_grant").Code() != "invalid_grant" {
		t.Error("a listed OAuth code was not kept")
	}
	if OAuthErrorFromCode("invalid_grant ").Code() != "other" || OAuthErrorFromCode("").Code() != "other" {
		t.Error("an unlisted OAuth code was not mapped to other")
	}
}

// The oauth_error field appears only with http_error; expires_in only on
// success.
func TestAttemptFieldGating(t *testing.T) {
	var b bytes.Buffer
	l := New(&b, func() time.Time { return time.Unix(0, 0) })
	l.Attempt(Attempt{Failure: ClassBadResponse, HTTPStatus: 200, OAuth: OAuthOther, ExpiresIn: 9, NextAttempt: time.Unix(1, 0)})
	if s := b.String(); strings.Contains(s, "oauth_error") || strings.Contains(s, "expires_in") {
		t.Errorf("line %s", s)
	}
	b.Reset()
	l.Attempt(Attempt{ExpiresIn: 300, HTTPStatus: 200, NextAttempt: time.Unix(1, 0)})
	want := `{"time":"1970-01-01T00:00:00.000Z","event":"attempt","squawk_version":"` + SquawkVersion + `","contract_version":"1.0","outcome":"success","http_status":200,"retry_count":0,"expires_in":300,"next_attempt":"1970-01-01T00:00:01.000Z","last_success":"none"}` + "\n"
	if b.String() != want {
		t.Errorf("got  %s\nwant %s", b.String(), want)
	}
}
