# squawk: specification and contract

**Contract version 1.1.** squawk reports `contract_version` `1.1` in every log line and by its
`version` command.

This document states requirements only: what squawk does, and what the contract between squawk,
the secrets agent beside it and the platform that configures the pod binds. How squawk meets them
is the code's business, and the README records the choices made. Values a platform sets for its own
deployment (names, addresses, lifetimes it chooses, versions it pins) are not in this document.

## 1. squawk, in one paragraph

A secrets store trusts only an OAuth 2.0 authorization server (such as Keycloak). A workload proves
itself to that server with its own projected Kubernetes service-account token, presented as a
JWT-bearer client assertion in one client-credentials request (Keycloak's federated client
authentication with a Kubernetes identity provider), and the server returns a short-lived access
token for the workload's own client. The store's agent (such as OpenBao's agent) logs in with that
access token and renders the workload's secrets into the pod's memory. squawk is the piece no
product supplies: a small sidecar beside every workload that reads the pod's dedicated projected
token from its path for every request, makes that one request, writes the access token to the pod's
in-memory token volume for the agent, and trades again before it expires. It never sees a secret
value or the store's token, holds no standing credential, **opens no listening socket**, and logs
only fixed fields of closed form.

## 2. Requirements

Every row is a requirement, not a preference.

| # | Requirement |
|---|---|
| H1 | **The assertion is read from its file path for every request, never held open, never cached, never used past its own expiry.** squawk decodes the token's unverified claims only to read `exp`, `aud` and `sub` for its own checks; the token endpoint verifies. **A token past `exp` is not sent**, judged when its request's body begins to be sent, to the whole second, and not when it was read (one that runs out in the moments after that is refused by the token endpoint, which checks `exp` itself); squawk makes no check of its own on `iat`, the token's age being bounded by the realm's maximum assertion age at the endpoint. The trailing newline is trimmed. The kubelet replaces the token by swapping a symlink, so the path is opened afresh each time; the volume is never mounted by sub-path. |
| H2 | **The documented request, exactly**: `grant_type=client_credentials`, `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`, `client_assertion=<the token>`, form-encoded POST to the realm's token endpoint. **No `client_id`, no client secret, no `Authorization` header.** If `golang.org/x/oauth2` is used, its parameters-style client authentication with an empty identifier and secret is required and its auto-detect style forbidden. |
| H3 | **Before trading, squawk checks the token on disk is its own**: `aud` exactly the expected audience, `sub` exactly the expected subject, both platform-set (3.3). On failure: not sent; the attempt's line names only the class (`audience_mismatch`, `subject_mismatch`), never the values compared. |
| H4 | **TLS to the token endpoint always verified** against the mounted bundle, the issuing chain of the endpoint's certificate alone, never a system-wide bundle. **No option to skip verification**, behind no flag, variable or build tag. HTTPS only; a plain-HTTP endpoint is refused at start (`config_refused`, `token_endpoint`). **The bundle's file is read afresh for every attempt, for a limited time (5 s) within the attempt's bound (H6)**, so an authority added to it or taken out of it counts from the next attempt, with no restart; it is never mounted by sub-path. **It counts only whole**: certificates, with nothing but blank space between and around them. Missing or malformed at start, it is a refused configuration (`config_refused`, `ca_bundle`); later, a failed attempt (`tls`), and nothing is sent. **An attempt goes by the newest read whose result has been handed to the loop when its wait ends**, and a read that does not end holds nothing up. So authorities no longer in the file are trusted in two cases only: by an attempt already under way when the file changed; and by every attempt until the result of a read begun since the change has been handed over. A read that ends in the same instant as the wait may be handed over just after it: it then counts from the next attempt, so that instant costs one attempt at the most. A pod made again trusts what the bundle holds then, and starts only if it can read it. |
| H5 | **The access token is written to the token volume, mode 0600, in one step**: a temporary file in the same directory with the mode set before content, whatever the directory's group or inherited bits, renamed over the target. |
| H6 | **Trade again at a fraction of the returned `expires_in`, with jitter**, a floor against a tiny value, on squawk's own timer, and **never more than 5 minutes between two attempts, jitter included**. **The rule**: with `E` the `expires_in` of the trade that wrote the token on disk, **the margin `M` is the larger of 30 s and `E`/5**, and a token is current with the margin while at least `M` of `E`, counted from its trade, is left; after a success the next attempt is due at a fraction of `E` drawn with jitter between 0.5 and 0.7, but **no later than `E` − `M`** and **no later than 5 minutes less squawk's own bound on one attempt's request, which covers reading the projected token file and the request together, counted from the attempt's start (30 s in v1.1), and less the room it reserves for its own disk writes, its line and its wake-ups (10 s in v1.1), counted from the success's attempt start, so that no two `attempt` lines are more than 5 minutes apart while squawk's own disk writes and wake-ups finish within the reserved room, whatever each request's duration** (the rule back-off keeps, H7), and **no sooner than 10 s** (the floor), the floor prevailing if they meet. |
| H7 | **Exponential back-off with jitter to a cap of at most 5 minutes, jitter included** (between two `attempt` lines, while squawk's own disk writes and wake-ups finish within the room H6 reserves), for as long as the pod runs; every attempt logs its line (H9). During an outage the last token stays until its own expiry, then is removed (`token_removed`). |
| H8 | **squawk opens no listening socket of any kind**: the pod shares one network namespace with the workload's containers, and the kubelet's HTTP and gRPC probes connect to the pod's address, so a loopback-only listener cannot serve them and any other listener would be reachable from the workload. **The probes are exec probes running squawk's own binary** (the image has no shell). **Startup** passes when a current access token is on disk with at least the margin left (H6's `M`), or when squawk's own volume records a success earlier in this pod's life (`last_success` not `0`), so the first-start gate holds and a squawk restarted mid-life during an outage is not held. **Readiness** passes once startup has passed and **never falls because a trade fails**, at the endpoint or at a local check. **Liveness** passes while the refresh loop has ticked within a bound, counted by the kernel's monotonic clock, which neither setting the machine's time nor its sleep moves, never on the endpoint's reachability. The loop's evidence of life and `last_success` are kept in squawk's own volume only (3.6), never in the token volume. A probe writes nothing to the log, and its output is at most a fixed code from H9's lists. Probe timings allow for sandboxed runtimes' slower timing. |
| H9 | **The log line.** One structured record per line on standard output; every field a closed code, a number, a timestamp or a version from the build. Every line carries `time`, `event`, `squawk_version` and `contract_version`. **`last_success` is a number**: the Unix time in whole seconds (UTC) of the pod's most recent successful trade, read from squawk's own volume, or `0` before the pod's first success; never a string. **It is the pod's, not the container's**: kept across a restart of squawk's container, starting at `0` with a new pod (3.6), so a restarted container's `start` line carries the pod's last success. The kinds, fields and closed lists are in "The log line" below. **Never written**: anything in "What squawk never writes" below. **No level or mode widens the line. A structural inability to emit, not a redaction.** **One exception, by time and cause: whatever the Go runtime and its libraries write to standard error before squawk's first statement.** No Go program can stop it from inside. What is known to cause it is the platform's to set on squawk's container, never the workload owner's: Go's own environment variables (`GODEBUG`, `GOMEMLIMIT`, `GOGC`, `GOMAXPROCS`, `GOTRACEBACK`), or too little memory or too few threads for Go to start. By then squawk has read no file, no token and no address. The platform's validating policy refuses a pod that sets any of these variables on squawk's container. Any new line kind, field or class is a contract change. |
| H10 | **Never forwards a token**: no proxy mode, no socket, no path that copies it anywhere but the contract's file. |
| H11 | **A long-lived native sidecar on arm64 and x86_64**, exiting cleanly within the grace period; one static binary, no shell. |
| H12 | **Runs under a sandboxed container runtime (such as gVisor) on both architectures**: no host networking, raw sockets or capabilities; non-root; read-only root; ordinary outbound TCP only. |
| H13 | **No standing credential, never a secret value, never the store's token.** Inputs: the projected token, the four values of 3.3, the mounted bundle. |
| H14 | **Fails loudly from outside the pod, without taking a running pod out of service**: at first start, the startup probe holds the pod (H8); at any time, the `attempt` and `token_removed` lines name the failure class (H9), which monitoring reads; a refused configuration exits with `config_refused`. No readiness signal of loss: loss is shown by the line. |
| H15 | **Its version and the contract version are readable from outside without a listener**: in every log line (H9) and by the digest-pinned image the pod runs; any further carrier opens no socket and carries no token. 1.1 builds report `contract_version` `1.1`. |

### The log line

| `event` | When | Further fields |
|---|---|---|
| `start` | Once, at process start. | `last_success` |
| `config_refused` | At start, if a platform-set value is missing or malformed; squawk then exits. | `config_item`, one of `token_endpoint`, `ca_bundle`, `expected_audience`, `expected_subject`. Never the value itself. |
| `attempt` | Once per trade attempt, success or failure, at least every 5 minutes while squawk's own disk writes and wake-ups finish within the room H6 reserves. | `outcome` (`success`, `failure`); `failure_class` (absent on success); `http_status` (a number, only when the endpoint answered); `oauth_error` (RFC 6749 section 5.2's token-endpoint codes, `server_error`, `temporarily_unavailable`, else `other`; only on an error answer); `retry_count`; `expires_in` (seconds, success only); `next_attempt` (timestamp); `last_success` |
| `token_removed` | When an outage outlasts the access token and squawk removes it at its expiry. | `last_success` |
| `stop` | At clean termination. | `last_success` |

**`failure_class`, closed list**: `no_token_file`, `token_unreadable`, `token_expired`,
`audience_mismatch`, `subject_mismatch` (the local checks, H1 and H3); `dns`, `connect`, `timeout`,
`tls` (transport); `http_error` (the endpoint answered other than success; see `http_status` and
`oauth_error`); `bad_response` (an unparsable answer, one with no token, or one whose `expires_in`
is larger than a duration holds or whose lifetime, counted from the attempt's start, is over when the
answer arrives); `write_failed` (the token file, or the success's record in squawk's own volume,
could not be written). Any new class is a contract change.

### What squawk never writes

- Secret values of any kind (squawk never sees one).
- Tokens of any kind, whole or in part, and no hash, prefix, suffix or fingerprint of one.
- Token claims, any of them: no `sub`, `aud`, `iss`, `azp`, `jti`, `kid`, `iat` or `exp` value. A
  local check's failure is named by its class, never by the values compared.
- The request or response body, any header, `error_description` or any free text the endpoint returns.
- Error strings from libraries or the operating system, which may embed the URL, an address or a body.
- The configuration's values: the endpoint URL, the realm or its issuer, the expected subject, file
  paths, the CA bundle or any certificate's subject, issuer or fingerprint.
- Network detail: hostnames, IP addresses, resolved addresses, ports, the peer's TLS details.
- Anything from the environment or the filesystem beyond the fixed fields above.
- Debug or verbose output of any kind: no level widens the line. (H9 states the one exception: what Go
  itself writes before squawk begins.)

## 3. The pair's contract (1.1)

What squawk writes, what the secrets agent reads, what the pod provides, and what the platform's
admission policies set and check. **Separation between the pod's containers is by mount first;
owners and modes are a second layer, never the barrier.**

### 3.1 The dedicated projected token

- **One projected service-account token volume, the only one in the pod** (the validating policy
  refuses any other). Its audience is exactly the issuer URL of the realm the workload's client lives
  in (3.2), never another realm's, never the store. Lifetime 600 s, Kubernetes' minimum.
- **Mounted only in squawk's container**, whole, never by sub-path. **No shared process namespace.**
- The pod's default service-account token is mounted nowhere; this token is the one exception, and it
  is refused at the Kubernetes API because its audience is not the API server's.

### 3.2 The audience, the subject, the one-realm invariant

- **The literal `aud` is the issuer URL of the realm in which the workload's client lives.** Where
  realms share one hostname and are distinguished by path, each realm's issuer, and therefore each
  audience, remains distinct by its path.
- **The binding to the workload's own client is by `sub`**
  (`system:serviceaccount:<namespace>:<service account>`, exact match), checked locally (H3), never
  sent (H2).
- **The one-realm invariant**: a namespace's subject exists as a client only in that namespace's own
  realm, one client per subject; the platform makes and removes each workload's client. Where a proxy
  in front of the authorization server can confine each network path to one realm, that confinement is
  a second, independent layer.

### 3.3 The platform sets, squawk reads, the pod may not change

Four values, set by the platform's mutating policy from a per-namespace identity record the
provisioner writes, and refused by the validating policy if absent or altered:

1. **the token endpoint**, HTTPS, of the form `https://<the server's name>/realms/<realm>/protocol/openid-connect/token`,
   the realm the namespace's own;
2. **the certificate authority bundle**: the issuing chain of the endpoint's certificate alone, from a
   per-namespace source only the provisioner writes;
3. **the expected audience**: the realm's issuer URL;
4. **the expected subject**: the client's federated subject.

The validating policy checks, from the identity record and never the pod: the projected token's
audience equals the realm's issuer URL; the endpoint's realm path and the audience name the same
realm; the realm is the namespace's own; **each of these compares whole values**: the endpoint equals,
exactly, the form above built from the server's name and the namespace's realm, and the audience
equals, exactly, that realm's issuer URL under the same name, never a prefix, substring or pattern
match, and nothing parsed out of a value the check has not built; the expected subject is the pod's
own service account; the pod's service account is the one the identity record names.

squawk reads these from its container's configuration and nothing else; a missing or malformed value
is a refused start (`config_refused`).

### 3.4 The token volume

- In-memory, **mounted only in squawk's and the agent's containers**.
- **squawk and the agent run as one fixed non-root UID `U`.** The token file: owner `U`, **mode
  0600**. squawk writes nothing else there; the agent writes nothing there and deletes nothing there
  (3.7 item 1).
- **`U` is reserved**: the validating policy refuses any workload container running as `U`.

### 3.5 The rendered-secrets volume, and who reads what

- In-memory, **mounted in the agent's container read-write and the workload's containers read-only,
  never squawk's**. No token is ever written to it.
- **The pod's group `G`** is a GID the platform sets per namespace (never 0, never `U`'s primary
  group), applied as the pod's filesystem group. **Rendered files: owner `U`, group `G`, mode 0440**;
  a sentinel rendered last, carrying no secret.
- `G` also reaches the token volume's directory; it grants nothing there, because the token file is
  0600 and no workload container mounts that volume.
- Whatever the means, the requirements stand: workload containers read rendered files and nothing
  else; none mounts the token volume or the projected token; the token file is readable only by `U`.

### 3.6 squawk's own volume

A small in-memory volume **mounted only in squawk's container**, holding **the loop's evidence of
life and `last_success`** (H8, H9), so both survive a restart of squawk's container within the pod's
life and start afresh with a new pod. Nothing else is written there; no other container mounts it.

### 3.7 The agent's reference configuration

The store's own agent, pinned to the store's version, configured **by the platform, never the
workload's owner**, in configuration the platform owns; the workload's owner sets none of the agent's
environment or arguments (an environment variable or flag overrides the file's log level):

1. **Login**: JWT auto-auth only, reading the token volume, with the workload's role from the identity
   record; no fallback login. For a tenant's pod, the login mount is a JWT mount inside the tenant's own
   store namespace that trusts the tenant's own realm, its role binding the workload's client as the
   authorized party. The setting that deletes the JWT after reading is **set false
   explicitly**, never left to its default, which would delete squawk's token file on every read; the
   switch that re-authenticates on new credentials is never set.
2. **No listener and no API proxy.**
3. **No token sink and no cache of either kind.**
4. **Templates generated by the platform** from a declarative list (store path, key, file name), never
   template text the workload's owner wrote; **templates place values only, never compute on them** (no
   parsing, arithmetic, `explode`, `plugin` or `parseJSON` on a secret value); no template runs a command.
5. **Rendered files** as 3.5, the sentinel last.
6. **TLS to the store always verified** against **the store's CA chain alone**, set by the platform
   from a source only the platform writes and mounted in the agent's container only, never a
   system-wide bundle; no option to skip verification set by any means (configuration, environment or
   argument); the store's address set by the platform.
7. **The log level pinned to `info` and the format to JSON**; never debug or trace in a workload's
   pod. No token or secret at any level used.
8. **No cache, API proxy, listener or exec** is added to this configuration without a fresh review.
9. **Store-token lifetimes are the store's, not the agent's**: the agent renews to the maximum and
   logs in again, with the current access token, when its store token expires or stops renewing.
   squawk does nothing with store tokens.
10. **Never exits on error; retries forever. Its readiness never falls only because a store login
    fails.**

### 3.8 Order of start, and a token lost mid-life

Both squawk and the agent are **native sidecars**, squawk first, the agent second, the workload's
containers after.

- **At first start**: squawk's startup probe holds the agent until a current token is on disk; the
  agent's startup probe holds the workload's containers until its first complete render. No probes are
  injected into the workload's containers.
- **The start gate holds at first start only.** If squawk restarts or loses its token while the pod
  runs, the workload's containers keep running on the files already rendered, **and the pod stays
  ready**: squawk's restarted startup probe passes on its recorded success (H8), and its readiness does
  not fall. **The loss is signaled by squawk's log line** (`attempt` failures, `token_removed`), which
  monitoring reads, from `last_success`, to alert on a long gap without a successful trade; the agent's
  next login waits on a current token.
- **If the agent restarts mid-life**, its startup probe passes on the sentinel already in the
  rendered-secrets volume, which lives as long as the pod, so the pod stays ready and the workload's
  containers keep the files already rendered; its next login waits on a current token and a reachable
  store.

### 3.9 What the platform's admission policies set and check

- **The mutating policy adds** the two sidecars and their exec probes (squawk's as H8; the agent's
  startup probe holding the workload's containers until the first complete render and passing on the
  sentinel after an agent restart; no probe in the workload's containers); the one projected token volume
  (squawk only); the token volume (squawk and the agent); squawk's own volume (squawk only); the
  rendered-secrets volume (agent read-write, workload containers read-only); `U`; `G`; the four values
  of 3.3; the agent's configuration (3.7) and generated templates; the store's CA chain for the agent,
  in the agent's container only; the digest-pinned images; every identity value from the per-namespace
  record.
- **The validating policy refuses** a pod that, after mutation: lacks the pair or carries it altered;
  carries a container named `squawk` that is not the injected one; carries any other projected
  service-account token volume; mounts any of the four volumes or the projected token other than as
  above, or by sub-path; shares the process namespace; runs a workload container as `U`; fails any of
  3.3's checks; changes the agent's log level or format, or sets its environment or arguments; alters
  the store's CA chain for the agent or mounts it in another container; or references an unpinned
  image. Every rule matches squawk by its exact name, never a prefix or pattern. The policy is scoped to
  tenant workloads, never the platform's own bootstrap components.

### 3.10 Enrollment

- **No workload trades while the projected token crosses any plain-HTTP leg** on its way to the token
  endpoint. A projected token can be replayed at the endpoint until it expires, so a cleartext leg
  exposes it. squawk cannot see a leg behind the endpoint it verifies, so this is the platform's
  enrollment gate; each value of the endpoint is checked against it before any workload trades through it.
- Where a realm administrator holds a right that can mint workload identities (changing the identity
  provider's keys or a client's federated subject), that administrator can impersonate the realm's
  workloads; the platform decides whether to remove such rights before enrolling workloads.

## 4. The fake-endpoint suite (CI; no credential; both architectures)

Against a fake endpoint and a throwaway authority the suite makes at run time. **Every test plants
canaries** in the assertion, bodies, headers, `error_description` and the configuration's values, and
asserts squawk's whole log and every probe output hold none; **a positive control** routes a canary
around the log guard and must fail the same assertion.

1. Request shape exactly as H2.
2. Re-read per request across a kubelet-style symlink swap.
3. Trailing newline trimmed.
4. Local checks (wrong `aud`, wrong `sub`, past `exp`): never sent, the class named; **a token with an
   old `iat` but a future `exp` is sent** (H1 checks no `iat`).
5. Success: mode 0600 even under a group-owned setgid directory, written atomically, next trade by
   H6's rule (between 0.5 and 0.7 of `expires_in`, never later than `expires_in` less the margin or 5
   minutes less the request bound (the token-file read and the request together) and the reserved room,
   counted from the success's attempt start, never sooner than 10 s, the floor prevailing if they meet),
   with the expected result for each lifetime:
   **30 s**: `M` 30 s, so `E` − `M` is 0 s, below the 10 s floor, and the next trade is exactly 10 s
   after the success (the floor governs); **300 s**: `M` 60 s, the band 150 s to 210 s lies inside
   `E` − `M` (240 s) and the ceiling (260 s with squawk's 30 s request bound and 10 s of room), so the
   next trade falls between 150 s and 210 s (the band governs); **600 s**: `M` 120 s, the band 300 s
   to 420 s against `E` − `M` (480 s) and the ceiling, so the next trade is exactly the ceiling: 5
   minutes less the request bound and the reserved room (260 s with squawk's 30 s request bound and
   10 s of room; the ceiling governs); the floor holds. The suite exercises the condition: a run whose
   disk writes and wake-ups take up to the reserved room keeps every gap between `attempt` lines
   within 5 minutes, and one whose writes and wake-ups exceed it is shown to break it.
6. Error answers (400 with a canary `error_description`, 401, 403, 500, 502 HTML, unparsable 200, 200
   without a token): status and listed code or `other` only.
7. Transport: refused, slow, hung, untrusted certificate, certificate outside the mounted chain, plain
   HTTP refused at start; the mounted bundle replaced while squawk runs, counted from the next attempt, a bundle cut short, and a read of it that does not end or ends with the wait (H4).
8. Back-off progression and cap; **no two attempts more than 5 minutes apart, jitter included**, in
   back-off and in steady re-trading, while squawk's own disk writes and wake-ups finish within the
   room H6 reserves.
9. Outage: token kept until its expiry, then removed, with a `token_removed` line.
10. **Probes**: startup passes on a current token, and on a recorded `last_success` after a container
    restart with no token; **startup fails while no success is recorded (`last_success` `0`) and (i)
    no token is on disk, (ii) the token on disk has less than the margin left (with `expires_in`
    300 s, a token with 59 s left fails and one with 61 s left passes), or (iii) the token on disk is
    past its expiry**; **readiness, once startup has passed, stays passing through every trade
    failure** (endpoint errors, transport failures, local-check failures, the token removed); liveness
    fails only when the loop stalls; probe output is a fixed code only.
11. **No listening socket**: squawk's process holds none at any point in the suite.
12. Clean termination, no partial file, a `stop` line.
13. Nothing else written to the token volume.
14. Versions in every line, `contract_version` `1.1`.
15. **The line's schema**: every line of every test has exactly its kind's fields (H9), each `event`,
    `outcome`, `failure_class`, `oauth_error` and `config_item` from its closed list; `last_success`
    an integer on every line that carries it; each `config_item` refusal exits.
16. **`last_success` across a restart**: kept in squawk's own volume, read at `start`, `0` only before
    the pod's first success, and a restarted container's first line carrying the value recorded
    before the restart.
17. **Probes write nothing to the log.**

## 5. Build

1. **Go**, one static binary, no cgo, arm64 and x86_64, built with the exact toolchain named in
   `go.mod`; dependencies minimal, pinned, and each one's license and advisories recorded before it is
   added.
2. **The image**: scratch (or distroless), running as `U`, read-only root, no shell; multi-architecture;
   SBOM and build provenance with each image; **consumed by digest, never a floating tag**.
   - **Each release image's build record is signed, as a GitHub artifact attestation** of the image's build
     provenance, naming the workflow, the repository, the commit and the triggering event. The release
     workflow makes one for each image digest it publishes, its subject the image's fully qualified name
     without a tag and its `sha256` digest, and attests the image's SBOM with it, from a JSON SBOM.
   - **Verifying a release** means checking that record for the pinned digest against this repository, the
     release workflow's path, the reviewed commit and a build machine of GitHub's own (not a self-hosted
     runner), all four, and the SBOM's attestation for the same digest, by the same four. A check that
     reads only the repository does not meet this requirement.
   - An attestation says where and how an image was built, not that it is secure: item 4's reviews stand.
3. **CI holds no credential of any deployment and never reaches a real token endpoint or store**; its
   tests are section 4. **The workflows are locked down for a public repository**:
   - The only credentials any workflow uses are the ones GitHub creates for each job: the `GITHUB_TOKEN`
     and, in the release job only, the identity GitHub issues to the job under the `id-token` permission,
     which signing the build record needs. No workflow holds a stored secret.
   - Every workflow's default permissions are read-only: the repository's workflow permissions setting is
     the restricted one, and each workflow's `permissions` key grants no more than read at the workflow
     level.
   - The permissions to publish an image and write a build record (`packages`, `attestations` and
     `id-token` at write) are granted only to the release job, by its own `permissions` key. The release
     job runs only from a tag or a push to the default branch, never from a pull request.
   - Pull requests run CI only through the `pull_request` event. No workflow uses the privileged triggers
     `pull_request_target` or `workflow_run`, so an outsider's pull request runs no workflow that can
     publish or that holds more than read permissions.
   - A first-time outside contributor's workflow runs wait for a maintainer's approval, or, stricter,
     every outside contributor's do. A maintainer approving a run reads its changes to
     `.github/workflows/` first.
4. **Every change to token handling is reviewed** by an independent reviewer before it merges, and
   each release is reviewed before any pod uses it.
5. **The registry**: release images are published to GitHub's container registry (`ghcr.io`) as a public
   package, pulled without a credential and always by digest
   (`ghcr.io/<namespace>/<image>@sha256:<digest>`). The first pull of an image on a machine that does not
   yet hold it needs the registry to be reachable from that machine; a pod on a machine that already holds
   the pinned digest does not.
6. **The license**: Apache License 2.0; copyright holder Lagrange Point, Inc. See `LICENSE` and `NOTICE`.

## 6. Versioning

**1.1.** Every change to section 3 raises the contract version, and the platform's admission policies
are updated in the same change set. squawk reports the contract version it implements (H15).

## 7. The operating note

An operating note for an operator outside the pod, written with the build, states: what each failure class
means and what to check first (the platform-set values, the authorization server's health, the network path
to it, the agent's sentinel); what never to do (mount a token elsewhere, skip TLS verification, copy a token
out); and what healthy looks like (trade cadence, `last_success`, versions, render cadence). It says that a
stale pod stays ready, and that an alert on a long gap without a successful trade, not readiness, is where
staleness shows.

## 8. What 1.1 asks of squawk's code

Each row is a change 1.1 makes to what code written to contract 1.0 must do.

| # | Change | Requirement | Proven by |
|---|---|---|---|
| C1 | Drop the local `iat` age check; decode only `exp`, `aud`, `sub` | H1 | section 4 test 4 |
| C2 | Cap the interval between any two attempts at 5 minutes, jitter included, in back-off and in steady re-trading, on H6's condition | H6, H7 | section 4 test 8 |
| C3 | Startup passes on a current token or a recorded `last_success`; readiness never falls on a trade or local-check failure once startup has passed | H8, 3.8 | section 4 test 10 |
| C4 | Keep `last_success` in squawk's own volume, read at start | 3.6, H9 | section 4 test 16 |
| C5 | The line's five kinds and their fields, names exactly as H9, closed lists, `last_success` on `attempt`, `token_removed`, `stop` and `start` | H9 | section 4 tests 6, 9, 12, 15 |
| C6 | `config_refused` with `config_item` from the closed list, then exit | H9, 3.3 | section 4 tests 7, 15 |
| C7 | `failure_class` from the closed list, local-check classes included | H3, H9 | section 4 tests 4, 15 |
| C8 | Probes write nothing to the log; probe output a fixed code only | H8, H9 | section 4 tests 10, 17 |
| C9 | `squawk_version` and `contract_version` (`1.1`) in every line | H9, H15 | section 4 test 14 |
| C10 | No readiness signal of loss; loss shown by the line | H14 | section 4 tests 9, 10 |
