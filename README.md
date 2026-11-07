# squawk

squawk is a small sidecar that trades a workload's projected Kubernetes service-account
token for a short-lived access token from an OAuth 2.0 token endpoint (a client-credentials
request carrying the projected token as a JWT-bearer client assertion), and writes that
access token to a file for a secrets agent in the same pod to log in with.

It holds no standing credential, never sees a secret value, opens no listening socket and
logs only fixed fields. The requirements and the contract with the pod around it are in
[CONTRACT.md](CONTRACT.md) (contract version 1.0, with four changes accepted for 1.1 and
implemented).

**Status: under construction; not released.** There is no published image or binary yet.

Changes come by pull request; see [CONTRIBUTING.md](CONTRIBUTING.md).

## Configuration

squawk reads its environment and nothing else. The four platform-set values (contract 3.3)
are required; a missing or malformed one refuses the start (a `config_refused` line naming
the item, never its value, and exit status 2).

| Variable | Contract item | Form |
|---|---|---|
| `SQUAWK_TOKEN_ENDPOINT` | `token_endpoint` | an absolute `https://` URL with a host, no user information, no fragment; plain `http` is refused |
| `SQUAWK_CA_BUNDLE` | `ca_bundle` | path to a PEM file of `CERTIFICATE` blocks only (at least one): the issuing chain of the endpoint's certificate. It is the only trust squawk uses; the system's store is never read |
| `SQUAWK_EXPECTED_AUDIENCE` | `expected_audience` | the projected token's `aud`, exactly (printable ASCII, no spaces) |
| `SQUAWK_EXPECTED_SUBJECT` | `expected_subject` | the projected token's `sub`, exactly (printable ASCII, no spaces) |

File locations, with defaults matching the reference layout. A wrong location shows as a
failure class at run time (`no_token_file`, `token_unreadable`, `write_failed`) or a failing
probe, not as a refused start:

| Variable | Default | What |
|---|---|---|
| `SQUAWK_ASSERTION_PATH` | `/var/run/secrets/squawk/assertion/token` | the projected token, opened afresh for every attempt (mount the volume whole, never by sub-path) |
| `SQUAWK_TOKEN_PATH` | `/var/run/squawk/token/token` | the access token squawk writes (mode 0600, by rename); its directory is the token volume |
| `SQUAWK_STATE_DIR` | `/var/run/squawk/state` | squawk's own volume: the loop's state (`state.json`: timestamps and the last failure class, no token or claim) |

The token may be given as `aud` (a string, or an array of exactly that one string) and
`sub`; `exp` must be in the future. `iat` is not checked (the token endpoint enforces the
maximum assertion age).

## Timings

| What | Value |
|---|---|
| Next trade after a success | 0.6 of `expires_in`, plus or minus 0.1 of it (jitter), at least 10 s |
| Back-off after the n-th consecutive failure | 1 s doubled n times, at most 240 s, then plus or minus 25 % |
| Longest interval between attempts | 5 minutes, jitter included, between attempt starts and between attempt lines: an attempt starts at most 5 minutes less the request bound and 1 s after the previous one started (a longer wait is drawn from the last tenth below that) |
| One request, connect to last byte | 30 s; redirects are not followed; no proxy is used, whatever the environment says |
| The loop's tick (expiry check, evidence of life) | at least every 5 s |
| Startup margin | 30 s of the token's life left, or half its life if that is less |
| Liveness bound | the loop ticked within the last 60 s |

During an outage the last access token stays until its expiry, then squawk removes it and
writes a `token_removed` line. A token file left by an earlier run whose expiry squawk did
not record is removed at start.

## Commands and probes

The image has no shell; the probes run squawk's own binary as exec probes.

| Command | What |
|---|---|
| `squawk` or `squawk run` | the sidecar; exits 0 on SIGTERM or SIGINT after writing a `stop` line |
| `squawk probe startup` | passes when the token file exists and the token has at least the startup margin left |
| `squawk probe readiness` | fails only while a local check of the projected token fails or the token file cannot be written; never because a trade failed |
| `squawk probe liveness` | passes while the loop ticked within the bound, whatever the token endpoint's state |
| `squawk version` | one JSON line: `{"squawk_version":"…","contract_version":"1.0"}` |

A probe exits 0 when it passes, 1 when it fails, and writes nothing to the log. On failure
its output is at most one failure class code (for example `audience_mismatch`) and a
newline. An unknown command exits 2 with no output.

## The log line

One JSON object per line on standard output, nothing on standard error. Every line carries
`time`, `event`, `squawk_version` and `contract_version`; the kinds are `start`,
`config_refused`, `attempt`, `token_removed` and `stop`, with the fields and closed lists in
[CONTRACT.md](CONTRACT.md) (C3). Timestamps are UTC, RFC 3339 with milliseconds.
`retry_count` is the number of consecutive failed attempts before this one.

The log layer (`internal/logline`) cannot carry text: its fields are values of types whose
only instances it declares itself, numbers and timestamps, and it has no method that takes a
string, an error or bytes.

## Layout

| Path | What |
|---|---|
| `cmd/squawk` | the binary's entry point and the process-level tests |
| `internal/logline` | the only writer of output |
| `internal/squawk` | configuration, local checks, the trade, the atomic write, the loop, the probes, and the fake-endpoint suite |
| `internal/testauth` | test-only helpers: a throwaway authority, test assertions, canaries and the output checks |
| `Dockerfile` | `FROM scratch`, the binary, user `65532:65532` (the platform's securityContext sets the real UID shared with the secrets agent) |

## Build and test

Go (the version in `go.mod`), standard library only:

```
go vet ./...
go test -race -count=1 ./...
CGO_ENABLED=0 go build -trimpath -o dist/squawk ./cmd/squawk
docker build -t squawk:local .
```

A few tests need Linux (the setgid directory case and the listening-socket check, which
reads `/proc`); elsewhere they skip, and CI runs them on Linux x86_64 and arm64. CI builds
the image and runs its version command; it publishes nothing.
