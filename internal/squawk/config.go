// Package squawk holds the sidecar: its configuration, the local checks of
// the projected token, the trade, the token file write, the refresh loop and
// the probes.
package squawk

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/url"
	"os"
	"strings"

	"github.com/LagrangePointInc/squawk/internal/logline"
)

// Environment variables. The first four are the platform-set values; the
// last three are file locations with defaults matching the reference layout.
const (
	EnvTokenEndpoint    = "SQUAWK_TOKEN_ENDPOINT"
	EnvCABundle         = "SQUAWK_CA_BUNDLE"
	EnvExpectedAudience = "SQUAWK_EXPECTED_AUDIENCE"
	EnvExpectedSubject  = "SQUAWK_EXPECTED_SUBJECT"
	EnvAssertionPath    = "SQUAWK_ASSERTION_PATH"
	EnvTokenPath        = "SQUAWK_TOKEN_PATH"
	EnvStateDir         = "SQUAWK_STATE_DIR"
)

// Default file locations.
const (
	DefaultAssertionPath = "/var/run/secrets/squawk/assertion/token"
	DefaultTokenPath     = "/var/run/squawk/token/token"
	DefaultStateDir      = "/var/run/squawk/state"
)

var pemBegin = []byte("-----BEGIN ")

const (
	maxValueLen  = 4096
	maxBundleLen = 1 << 20
)

// Paths are the file locations squawk uses.
type Paths struct {
	Assertion string // the projected token, read afresh for every attempt
	Token     string // the access token squawk writes
	StateDir  string // squawk's own volume
}

// Config is the validated configuration.
type Config struct {
	TokenEndpoint    string
	CABundle         string         // the mounted bundle's path, read afresh for every attempt
	RootCAs          *x509.CertPool // what the bundle held at start
	ExpectedAudience string
	ExpectedSubject  string
	Paths
}

// PathsFromEnv returns the file locations, using the defaults for unset or
// empty variables. A bad location shows up at run time as a failure class
// (no_token_file, token_unreadable, write_failed) or a failing probe.
func PathsFromEnv(getenv func(string) string) Paths {
	pick := func(name, def string) string {
		if v := getenv(name); v != "" {
			return v
		}
		return def
	}
	return Paths{
		Assertion: pick(EnvAssertionPath, DefaultAssertionPath),
		Token:     pick(EnvTokenPath, DefaultTokenPath),
		StateDir:  pick(EnvStateDir, DefaultStateDir),
	}
}

// LoadConfig reads and validates the configuration. On failure it returns
// the first item, in the fixed order of the list, that is missing or
// malformed; the value itself is never returned or logged.
func LoadConfig(getenv func(string) string) (Config, logline.ConfigItem, bool) {
	var c Config
	c.Paths = PathsFromEnv(getenv)

	ep := getenv(EnvTokenEndpoint)
	if !validEndpoint(ep) {
		return Config{}, logline.ConfigTokenEndpoint, false
	}
	c.TokenEndpoint = ep

	c.CABundle = getenv(EnvCABundle)
	pool, ok := loadBundle(c.CABundle)
	if !ok {
		return Config{}, logline.ConfigCABundle, false
	}
	c.RootCAs = pool

	c.ExpectedAudience = getenv(EnvExpectedAudience)
	if !validValue(c.ExpectedAudience) {
		return Config{}, logline.ConfigExpectedAudience, false
	}
	c.ExpectedSubject = getenv(EnvExpectedSubject)
	if !validValue(c.ExpectedSubject) {
		return Config{}, logline.ConfigExpectedSubject, false
	}
	return c, logline.ConfigItem{}, true
}

// validValue accepts a non-empty value of printable ASCII without spaces.
func validValue(v string) bool {
	if v == "" || len(v) > maxValueLen {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x21 || v[i] > 0x7e {
			return false
		}
	}
	return true
}

// validEndpoint accepts only an absolute https URL with a host, no user
// information and no fragment. Plain http is refused.
func validEndpoint(v string) bool {
	if !validValue(v) {
		return false
	}
	u, err := url.Parse(v)
	if err != nil {
		return false
	}
	return u.Scheme == "https" && u.Opaque == "" && u.Hostname() != "" &&
		u.User == nil && u.Fragment == "" && !strings.Contains(v, "#")
}

// loadBundle reads the mounted certificate bundle: PEM CERTIFICATE blocks
// only, at least one, with nothing but blank space between and around them, so
// a file that is cut short or half written is refused whole. (A file cut
// exactly between two blocks cannot be told from a shorter bundle.) The returned pool holds those certificates and nothing
// else; the system's trust store is never consulted.
func loadBundle(path string) (*x509.CertPool, bool) {
	if path == "" {
		return nil, false
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBundleLen+1))
	_ = f.Close()
	if err != nil || len(data) > maxBundleLen {
		return nil, false
	}
	pool := x509.NewCertPool()
	n := 0
	for {
		data = bytes.TrimSpace(data)
		if len(data) == 0 {
			break
		}
		// Decode skips what it cannot read up to the next whole block: what it
		// went over must begin with this block's first line and hold no other.
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" ||
			!bytes.HasPrefix(data, pemBegin) || bytes.Count(data[:len(data)-len(rest)], pemBegin) != 1 {
			return nil, false
		}
		data = rest
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, false
		}
		pool.AddCert(cert)
		n++
	}
	if n == 0 {
		return nil, false
	}
	return pool, true
}
