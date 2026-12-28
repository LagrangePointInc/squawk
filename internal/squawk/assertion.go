package squawk

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"strings"
	"time"

	"github.com/LagrangePointInc/squawk/internal/logline"
)

const maxAssertionLen = 64 << 10

// readAssertion reads the projected token from its path, opened afresh and
// closed before returning (the kubelet replaces it by swapping a symlink),
// trims the trailing newline, and runs the local checks (checkAssertion).
func readAssertion(cfg *Config, now time.Time) (string, logline.FailureClass) {
	f, err := os.Open(cfg.Assertion)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", logline.ClassNoTokenFile
		}
		return "", logline.ClassTokenUnread
	}
	data, err := io.ReadAll(io.LimitReader(f, maxAssertionLen+1))
	_ = f.Close()
	if err != nil || len(data) > maxAssertionLen {
		return "", logline.ClassTokenUnread
	}
	tok := strings.TrimRight(string(data), "\r\n")
	if tok == "" {
		return "", logline.ClassTokenUnread
	}
	for i := 0; i < len(tok); i++ {
		if tok[i] < 0x21 || tok[i] > 0x7e {
			return "", logline.ClassTokenUnread
		}
	}
	return tok, checkAssertion(cfg, tok, now)
}

// checkAssertion runs the local checks on a token as of now: exp in the
// future, aud exactly the expected audience, sub exactly the expected subject.
// The claims are decoded unverified, only for these checks; the token endpoint
// verifies the signature. iat is not checked: the endpoint enforces the
// maximum assertion age.
func checkAssertion(cfg *Config, tok string, now time.Time) logline.FailureClass {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" {
		return logline.ClassTokenUnread
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return logline.ClassTokenUnread
	}
	var claims struct {
		Exp *json.Number    `json:"exp"`
		Aud json.RawMessage `json:"aud"`
		Sub *string         `json:"sub"`
	}
	dec := json.NewDecoder(strings.NewReader(string(payload)))
	dec.UseNumber()
	if err := dec.Decode(&claims); err != nil || claims.Exp == nil {
		return logline.ClassTokenUnread
	}
	exp, err := claims.Exp.Float64()
	if err != nil || math.IsNaN(exp) || math.IsInf(exp, 0) {
		return logline.ClassTokenUnread
	}
	if float64(now.Unix()) >= exp {
		return logline.ClassTokenExpired
	}
	if !audienceIs(claims.Aud, cfg.ExpectedAudience) {
		return logline.ClassAudience
	}
	if claims.Sub == nil || *claims.Sub != cfg.ExpectedSubject {
		return logline.ClassSubject
	}
	return logline.NoFailure
}

// audienceIs accepts aud as the expected string, or as an array holding
// exactly that one string.
func audienceIs(raw json.RawMessage, want string) bool {
	if len(raw) == 0 {
		return false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s == want
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		return len(list) == 1 && list[0] == want
	}
	return false
}
