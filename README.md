# squawk

squawk is a small sidecar that trades a workload's projected Kubernetes service-account
token for a short-lived access token from an OAuth 2.0 token endpoint (a client-credentials
request carrying the projected token as a JWT-bearer client assertion), and writes that
access token to a file for a secrets agent in the same pod to log in with.

It holds no standing credential, never sees a secret value, opens no listening socket and
logs only fixed fields. The requirements and the contract with the pod around it are in
[CONTRACT.md](CONTRACT.md) (contract version 1.1).

**The name** comes from aviation. When radar interrogates an aircraft, its transponder answers with
a short code that says which aircraft it is, and that code is called its squawk. This program does
the same for a workload: asked who it is, it answers with the workload's own identity.

**Status: before 1.0.** Releases are published only by the release workflow, as one container
image for linux/amd64 and linux/arm64 in the GitHub Container Registry as
`ghcr.io/lagrangepointinc/squawk`, its digest in the release run's summary; the workflow makes no
release on the repository's Releases page. See [Releases](#releases) for how one is made and how
to verify it. How to run it in production, what
its failures mean and what never to do: [OPERATING.md](OPERATING.md).

Changes come by pull request; see [CONTRIBUTING.md](CONTRIBUTING.md). To report a security fault in
private, see [SECURITY.md](SECURITY.md).

## Configuration

squawk reads its environment and nothing else. The four platform-set values (contract 3.3)
are required; a missing or malformed one refuses the start (a `config_refused` line naming
the item, never its value, and exit status 2).

| Variable | Contract item | Form |
|---|---|---|
| `SQUAWK_TOKEN_ENDPOINT` | `token_endpoint` | an absolute `https://` URL with a host, no user information, no fragment; plain `http` is refused |
| `SQUAWK_CA_BUNDLE` | `ca_bundle` | path to a PEM file of `CERTIFICATE` blocks only (at least one): the issuing chain of the endpoint's certificate. It is the only trust squawk uses; the system's store is never read. The file is read afresh for every attempt, so a change of authority needs no restart (mount the volume whole, never by sub-path); a file that cannot be used then is a failed attempt, `tls`, with nothing sent. The file counts only whole: no other text between or around the certificates. An attempt waits up to 5 s for its read and goes by the newest read that has ended by then, so one that hangs does not hold it up |
| `SQUAWK_EXPECTED_AUDIENCE` | `expected_audience` | the projected token's `aud`, exactly (printable ASCII, no spaces) |
| `SQUAWK_EXPECTED_SUBJECT` | `expected_subject` | the projected token's `sub`, exactly (printable ASCII, no spaces) |

File locations, with defaults matching the reference layout. A wrong location shows as a
failure class at run time (`no_token_file`, `token_unreadable`, `write_failed`) or a failing
probe, not as a refused start:

| Variable | Default | What |
|---|---|---|
| `SQUAWK_ASSERTION_PATH` | `/var/run/secrets/squawk/assertion/token` | the projected token, opened afresh for every attempt (mount the volume whole, never by sub-path) |
| `SQUAWK_TOKEN_PATH` | `/var/run/squawk/token/token` | the access token squawk writes (mode 0600, by rename); its directory is the token volume |
| `SQUAWK_STATE_DIR` | `/var/run/squawk/state` | squawk's own volume, mounted in squawk's container only and living as long as the pod: the loop's state (`state.json`: the pod's last success, the token's recorded expiry and margin, the loop's last tick and the last failure class; no token or claim) |

The token may be given as `aud` (a string, or an array of exactly that one string) and
`sub`; `exp` must be in the future. `iat` is not checked (the token endpoint enforces the
maximum assertion age).

## Timings

`E` is the `expires_in` of the trade that wrote the token on disk; the margin `M` is the larger
of 30 s and `E`/5 (contract H6). A trade's time is the start of its attempt.

| What | Value |
|---|---|
| Next trade after a success | a fraction of `E` drawn between 0.5 and 0.7 (0.6 plus or minus 0.1), but no later than `E` − `M` and no later than 5 minutes less the request bound and 10 s of reserved room after the trade (260 s), and no sooner than 10 s, the floor prevailing (`E` 30 s: 10 s; `E` 300 s: 150 s to 210 s; `E` 600 s: 260 s) |
| Back-off after the n-th consecutive failure | 1 s doubled n times, at most 240 s, then plus or minus 25 % |
| Longest interval between attempts | 5 minutes, jitter included, between attempt starts and between attempt lines, whatever each request takes, while squawk's own disk writes, its line and its wake-ups between two lines finish within 10 s of reserved room. After a success or a failure the next attempt starts at most 5 minutes less the request bound and the 10 s of room after the previous one started (after a failure a longer wait is drawn from the last tenth below that), so attempt lines are also at most 5 minutes apart |
| One attempt's reads (the projected token, the bundle) and request, connect to last byte | 30 s together, counted from the attempt's start (the request gets what the reads left; reads that used it all send no request, and the attempt fails `timeout`); redirects are not followed; no proxy is used, whatever the environment says |
| The loop's tick (expiry check, evidence of life) | at least every 5 s |
| Startup margin | `M` of the token's life left, counted from its trade |
| Liveness bound | the loop ticked within the last 60 s, counted by the kernel's monotonic clock: neither setting the machine's time nor its sleep changes anything |

During an outage the last access token stays until its expiry (`E` counted from the attempt's
start, before the request was sent, so never later than the endpoint counts it), then squawk removes
it, at the loop's next tick, and writes a `token_removed` line. A token file left by an earlier run whose
expiry squawk did not record is removed at start. What squawk's own volume records for the token on disk is
never later than that token's own expiry: before a token is written whose expiry is earlier than the
recorded one, the record is lowered first, so a container restarted after failed state writes removes the
file no later than its own expiry (and earlier, on the safe side, when the recorded expiry was an earlier
token's).

## Commands and probes

The image has no shell; the probes run squawk's own binary as exec probes.

| Command | What |
|---|---|
| `squawk` or `squawk run` | the sidecar; exits 0 on SIGTERM or SIGINT after writing a `stop` line |
| `squawk probe startup` | passes when the token file exists and the token has at least the margin left, or when squawk's own volume records a success earlier in this pod's life |
| `squawk probe readiness` | passes on the same terms as startup, so once startup has passed it never falls: not on a failed trade, a local check's failure, a failed write or the token's removal. Loss shows in the log line |
| `squawk probe liveness` | passes while the loop ticked within the bound, whatever the token endpoint's state |
| `squawk version` | one JSON line: `{"squawk_version":"…","contract_version":"1.1"}` |

A probe exits 0 when it passes, 1 when it fails, and writes nothing to the log. On failure
its output is at most one failure class code (for example `audience_mismatch`) and a
newline. An unknown command exits 2 with no output. Any command exits 3 when squawk cannot take
its output for itself at start (no null device), or when the reader of its output has gone.

## The log line

One JSON object per line on standard output, nothing on standard error. Every line carries
`time`, `event`, `squawk_version` and `contract_version`; the kinds are `start`,
`config_refused`, `attempt`, `token_removed` and `stop`, with the fields and closed lists in
[CONTRACT.md](CONTRACT.md) (H9). `time` and `next_attempt` are UTC, RFC 3339 with milliseconds.
`last_success` is a number: the Unix time in whole seconds of the pod's most recent successful
trade, or `0` before the first; it is kept in squawk's own volume, so a restarted container's
`start` line carries it. `retry_count` is the number of consecutive failed attempts before this
one.

The log layer (`internal/logline`) cannot carry text: its fields are values of types whose
only instances it declares itself, numbers and timestamps, and it has no method that takes a
string, an error or bytes.

It is also the process's only way out. squawk's first act (`logline.TakeOutput`) is to keep a private
copy of standard output for the log layer and to point standard output and standard error at the null
device, so what a library or the Go runtime writes by itself (HTTP/2 or DNS debug output turned on by
`GODEBUG`, a complaint quoting an endpoint's bytes, a crash's trace) goes nowhere. A crash is therefore
seen only by its exit status, 2, with no `stop` line; [OPERATING.md](OPERATING.md) says what to do then.
**One exception, by time and cause: whatever the Go runtime and its libraries write to standard
error before squawk's first statement.** No Go program can stop it from inside. What is known to
cause it is the platform's to set on squawk's container, never the workload owner's: Go's own
environment variables (`GODEBUG`, `GOMEMLIMIT`, `GOGC`, `GOMAXPROCS`, `GOTRACEBACK`), or too little
memory or too few threads for Go to start. By then squawk has read no file, no token and no address.
The platform's validating policy refuses a pod that sets any of these variables on squawk's
container.

## Layout

| Path | What |
|---|---|
| `cmd/squawk` | the binary's entry point and the process-level tests |
| `internal/logline` | the only writer of output, and what closes every other way out |
| `internal/squawk` | configuration, local checks, the trade in the log's codes, the atomic write, the loop, the probes, and the fake-endpoint suite |
| `trade` | the one request to the token endpoint, as a package another program can import; what Go's own libraries write is the importing program's to close |
| `internal/testauth` | test-only helpers: a throwaway authority, test assertions, canaries and the output checks |
| `Dockerfile` | `FROM scratch`, the binary, user `65532:65532` (the platform's securityContext sets the real UID shared with the secrets agent) |
| `.github/workflows` | `ci.yml`, the tests and the image built and run on every change; `release.yml`, the release; `scan.yml`, the weekly scan for published faults in Go |
| `OPERATING.md` | for operators: failure classes, what to check first, what never to do |
| `SECURITY.md` | how to report a fault in private |

## Build and test

Go, exactly the toolchain named in `go.mod` (`toolchain go1.27.5`; CI checks it), standard
library only:

```
go vet ./...
go test -race -count=1 ./...
CGO_ENABLED=0 go build -trimpath -o dist/squawk ./cmd/squawk
docker build -t squawk:local .
```

A few tests need Linux (the setgid directory case and the listening-socket check, which
reads `/proc`, IPv6 tables included, and fails closed on a table it cannot read, so it needs a
kernel with IPv6); one needs a non-root user. Elsewhere they skip, and CI runs them on Linux
x86_64 and arm64 as a non-root user, failing on any skipped test. CI then builds the image for
both architectures by the release workflow's own steps, pushing only to a throwaway registry inside
the job, and runs each architecture's version command; it signs nothing and publishes nothing.

## Releases

A release is made by pushing a tag `vX.Y.Z` to a commit on `main` whose code reports version
`X.Y.Z` (`squawk version`). The tag starts [`.github/workflows/release.yml`](.github/workflows/release.yml),
and nothing else does. Before publishing anything it refuses a tag of any other form, a tag that is
not `v` followed by the code's version, a tagged commit that is not on `main`, and a version the
registry already holds; it runs CI's tests on both architectures at the tagged commit. Then it
publishes one image for `linux/amd64` and `linux/arm64` under one digest as
`ghcr.io/lagrangepointinc/squawk`, signs the image's build record and its SBOM (SPDX) as GitHub
artifact attestations (stored on GitHub and beside the image in the registry), reads the image back
by digest and runs it on both architectures, checks both signed records, and only then tags the
image with its version. There is no `latest` or other moving tag. The run's summary gives the
image's digest, each architecture's digest, the commit and the tag; the SBOM is kept with the run.

What is promised, and what is not: no run of the release workflow replaces an image that the
workflow itself published under a version. It checks that the version is absent before it
publishes and again just before it writes the tag, and two of its runs never overlap. The registry
itself cannot refuse a write, so this does not hold against anyone else who may write the package:
between the workflow's last check and its tag, such a writer could write the same version, which the
tag would then replace, and nothing in the workflow stops such a writer from replacing a released
image later. That is closed by a later change: once the first release has made the package, write
access to it is limited to the release workflow alone. Until then, and after it too, pin the image
by digest and verify it as below; a version tag alone is not proof of what was released.

### Verifying a release

Pull and pin the image by digest, never by tag. With the GitHub CLI, check the signed build record
and then the SBOM's, each against the repository, the release workflow's path, the release's
commit and a build machine of GitHub's own, all four (a check that reads only the repository is not
enough):

```
IMAGE=ghcr.io/lagrangepointinc/squawk@sha256:<the release's digest>
COMMIT=<the release's commit>
gh attestation verify "oci://$IMAGE" --repo LagrangePointInc/squawk \
  --signer-workflow LagrangePointInc/squawk/.github/workflows/release.yml \
  --source-digest "$COMMIT" --deny-self-hosted-runners
gh attestation verify "oci://$IMAGE" --repo LagrangePointInc/squawk \
  --signer-workflow LagrangePointInc/squawk/.github/workflows/release.yml \
  --source-digest "$COMMIT" --deny-self-hosted-runners \
  --predicate-type https://spdx.dev/Document/v2.3
```

Add `--source-ref refs/tags/vX.Y.Z` to check the tag as well, and `--bundle-from-oci` to read the
records stored in the registry instead of GitHub's. A signed record says where and how an image was
built, not that it is secure.

## License

squawk is licensed under the Apache License, Version 2.0; see `LICENSE` and `NOTICE`.
