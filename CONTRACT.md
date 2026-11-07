# squawk: specification and contract

**Contract version 1.0**, with four changes accepted for 1.1 and implemented (see
"Accepted for 1.1 and implemented" below). squawk reports `contract_version` `1.0`.

This document states requirements only: what squawk does, and what the contract between squawk,
the secrets agent beside it and the platform that configures the pod binds. How squawk meets them
is the code's business, and the README records the choices made.

## 1. squawk, in one paragraph

A secrets store trusts only an OAuth 2.0 authorization server (Keycloak, in the reference
deployment). A workload proves itself to that server with its own projected Kubernetes
service-account token, presented as a JWT-bearer client assertion in one client-credentials request
(Keycloak's federated client authentication with a Kubernetes identity provider), and the server
returns a short-lived access token for the workload's own client. The store's agent (OpenBao's agent,
in the reference deployment) logs in with that access token and renders the workload's secrets into
the pod's memory. squawk is the piece no product supplies: a small sidecar beside every workload that
reads the pod's dedicated projected token from its path for every request, makes that one request,
writes the access token to the pod's in-memory token volume for the agent, and trades again before it
expires. It never sees a secret value, holds no standing credential, opens no listening socket, and
reports a failure from outside the pod without a listener.

## 2. Requirements

Every row is a requirement, not a preference.

| # | Requirement |
|---|---|
| H1 | **The assertion is read from its file path for every request**, never held open, never cached, never used past its own expiry. squawk decodes the token's unverified claims only for its own checks; the token endpoint verifies. A token past `exp` is not sent (see C1). The trailing newline is trimmed. The kubelet replaces the token by swapping a symlink, so the path is opened afresh each time; the volume is never mounted by sub-path. |
| H2 | **The documented request, exactly**: `grant_type=client_credentials`, `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`, `client_assertion=<the token>`, form-encoded POST to the token endpoint. **No `client_id`, no client secret, no `Authorization` header.** |
| H3 | **Before trading, squawk checks the token on disk is its own**: `aud` exactly the expected audience, `sub` exactly the expected subject, both platform-set (3.3). On failure: not sent, not ready, the log names only the check. |
| H4 | **TLS to the token endpoint always verified** against the mounted bundle, the issuing chain of the endpoint's certificate alone, never a system-wide bundle. **No option to skip verification**, behind no flag, variable or build tag. HTTPS only; a plain-HTTP endpoint is refused at start. |
| H5 | **The access token is written to the token volume, mode 0600, in one step**: a temporary file in the same directory with the mode set before content, whatever the directory's group or inherited bits, renamed over the target. |
| H6 | **Trade again at a fraction of the returned `expires_in`, with jitter**, a floor against a tiny value, on squawk's own timer (bounded by C4). |
| H7 | **Exponential back-off with jitter to a cap**, for as long as the pod runs (bounded by C4). During an outage the last token stays until its own expiry, then is removed. |
| H8 | **squawk opens no listening socket of any kind**: the pod shares one network namespace with the workload's containers, and the kubelet's HTTP and gRPC probes connect to the pod's address, so a loopback-only listener cannot serve them and any other listener would be reachable from the workload. **The probes are exec probes running squawk's own binary** (the image has no shell). **Startup** passes only when a current token is on disk with at least the margin left; **readiness** is as C2 states; **liveness** passes while the refresh loop has ticked within a bound, never on the endpoint's reachability. The loop's evidence of life is kept in squawk's own volume only, never in the token volume. Probe timings allow for sandboxed runtimes' slower timing. |
| H9 | **The log line carries only fixed fields** (C3): the HTTP status, the OAuth `error` code from a fixed list (RFC 6749 section 5.2's token-endpoint codes plus `server_error` and `temporarily_unavailable`; anything else `other`), and fields squawk computes itself. Never a body, the request, a header, an error string that may embed either, or `error_description`; no mode prints more. **A structural inability to emit, not a redaction.** |
| H10 | **Never forwards a token**: no proxy mode, no socket, no path that copies it anywhere but the contract's file. |
| H11 | **A long-lived native sidecar on arm64 and x86_64**, exiting cleanly within the grace period; one static binary, no shell. |
| H12 | **Runs under a sandboxed container runtime (such as gVisor) on both architectures**: no host networking, raw sockets or capabilities; non-root; read-only root; ordinary outbound TCP only. |
| H13 | **No standing credential, never a secret value.** Inputs: the projected token, the four values of 3.3, the mounted bundle. |
| H14 | **Fails loudly from outside the pod**: readiness false when a local check fails or the token cannot be written, and the fixed fields naming the failure class. |
| H15 | **Its version and the contract version are readable from outside without a listener**: in the start log line and by the digest-pinned image the pod runs; any further carrier opens no socket and carries no token. |

## 3. The pair's contract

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
- **The provisioner's invariant**: a namespace's subject exists as a client only in that namespace's
  own realm, one client per subject.

### 3.3 The platform sets, squawk reads, the pod may not change

Four values, set by the platform's mutating policy from a per-namespace identity record the
provisioner writes, and refused by the validating policy if absent or altered:

1. **the token endpoint**, HTTPS;
2. **the certificate authority bundle**: the issuing chain of the endpoint's certificate alone, from a
   per-namespace source only the provisioner writes;
3. **the expected audience**: the realm's issuer URL;
4. **the expected subject**: the client's federated subject.

The validating policy checks, from the identity record and never the pod: the projected token's
audience equals the realm's issuer URL; the realm is the namespace's own; the expected subject is the
pod's own service account; the pod's service account is the one the identity record names.

squawk reads these from its container's configuration and nothing else; a missing or malformed value
is a refused start.

### 3.4 The token volume

- In-memory, **mounted only in squawk's and the agent's containers**.
- **squawk and the agent run as one fixed non-root UID `U`.** The token file: owner `U`, **mode
  0600**. squawk writes nothing else there; the agent writes nothing there.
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

A small in-memory volume **mounted only in squawk's container**, for the loop's evidence of life (H8)
and `last_success` across restarts (C3). Nothing else is written there; no other container mounts it.

### 3.7 The agent's reference configuration

The store's own agent, pinned to the store's version, configured **by the platform, never the
workload's owner**:

1. **Login**: JWT auto-auth only, reading the token volume, with the workload's role from the identity
   record; no fallback login. The setting that deletes the JWT after reading is set false (by default
   it would delete squawk's token file).
2. **No listener and no API proxy.**
3. **No token sink and no cache.**
4. **Templates generated by the platform** from a declarative list (store path, key, file name), never
   free-form template text; templates place values only; no template runs a command.
5. **Rendered files** as 3.5, the sentinel last.
6. **TLS to the store always verified** against the store's CA; the store's address set by the
   platform.
7. **No token or secret at any log level used**; the log level and format pinned by the platform.
8. **Never exits on error; retries forever.**

### 3.8 Order of start, and a token lost mid-life

Both squawk and the agent are **native sidecars**, squawk first, the agent second, the workload's
containers after.

- **At first start**: squawk's startup probe holds the agent until a current token is on disk; the
  agent's startup probe holds the workload's containers until its first complete render. No probes are
  injected into the workload's containers.
- **The start gate holds at first start only.** If squawk restarts or loses its token while the pod
  runs, the workload's containers keep running on the files already rendered, and the agent's next
  login waits on a current token. Readiness is as C2 states; a long gap without a successful trade is
  for monitoring to alert on, from `last_success` in the log line.

### 3.9 What the platform's admission policies set and check

- **The mutating policy adds** the two sidecars and their exec probes; the one projected token volume
  (squawk only); the token volume (squawk and the agent); squawk's own volume (squawk only); the
  rendered-secrets volume (agent read-write, workload containers read-only); `U`; `G`; the four values
  of 3.3; the agent's configuration and generated templates; the digest-pinned images; every identity
  value from the per-namespace record.
- **The validating policy refuses** a pod that, after mutation: lacks the pair or carries it altered;
  carries any other projected service-account token volume; mounts any of the four volumes or the
  projected token other than as above, or by sub-path; shares the process namespace; runs a workload
  container as `U`; fails any of 3.3's checks; or references an unpinned image.

### 3.10 Enrollment

- **No workload trades while the projected token crosses any plain-HTTP leg** on its way to the token
  endpoint. A projected token can be replayed at the endpoint until it expires, so a cleartext leg
  exposes it. squawk cannot see a leg behind the endpoint it verifies, so this is the platform's
  enrollment gate.
- **No realm administrator holds a right that can mint workload identities** (changing the identity
  provider's keys or a client's federated subject) from outside the cluster.

## 4. The fake-endpoint suite (CI; no credential; both architectures)

Against a fake endpoint and a throwaway authority the suite makes at run time. **Every test plants
canaries** in the assertion, bodies, headers, `error_description` and the configuration's values, and
asserts squawk's whole log and every probe output hold none; **a positive control** routes a canary
around the log guard and must fail the same assertion.

1. Request shape exactly as H2.
2. Re-read per request across a kubelet-style symlink swap.
3. Trailing newline trimmed.
4. Local checks (wrong `aud`, wrong `sub`, past `exp`): never sent, not ready, check named. An old
   `iat` with a current `exp` **is** sent (C1).
5. Success: mode 0600 even under a group-owned setgid directory, written atomically, next trade by
   the margin rule, floor holds.
6. Error answers (400 with a canary `error_description`, 401, 403, 500, 502 HTML, unparsable 200, 200
   without a token): status and listed code or `other` only.
7. Transport: refused, slow, hung, untrusted certificate, certificate outside the mounted chain, plain
   HTTP refused at start.
8. Back-off progression and cap.
9. Outage: token kept until its expiry, then removed.
10. Probes: startup, readiness (C2) and liveness as H8; liveness fails only when the loop stalls.
11. No listening socket: squawk's process holds none at any point.
12. Clean termination, no partial file.
13. Nothing else written to the token volume.
14. Versions in the start log line.

Also: `last_success` survives a restart (C3); no interval between attempts over 5 minutes, jitter
included, at the cap (C4); every line kind's fields exactly as C3.

## 5. Build

1. **Go**, one static binary, no cgo, arm64 and x86_64; dependencies minimal, pinned, and each one's
   license and advisories recorded before it is added.
2. **The image**: scratch (or distroless), running as `U`, read-only root, no shell; multi-architecture;
   signed, with the signing trust named before the first release; SBOM and build provenance with each
   image; consumed by digest, never a floating tag.
3. **CI holds no credential and never reaches a real token endpoint or store**; its tests are section 4.

## 6. Versioning

Every change to section 3 raises the contract version, and the platform's admission policies are
updated in the same change set. squawk reports the contract version it implements (H15).

## Accepted for 1.1 and implemented

These four changes to the 1.0 text are accepted for 1.1 and already implemented; until 1.1 is
written, squawk reports `contract_version` `1.0`.

| # | Change | Replaces |
|---|---|---|
| C1 | The local check of the projected token reads `exp` only; there is no separate `iat` age check (the token endpoint enforces the maximum assertion age). | H1's `iat` clause; the suite's stale-`iat` case becomes: an old `iat` with a current `exp` is sent. |
| C2 | **Readiness never falls only because a trade fails** (transport, an error answer, a bad response), nor when the access token is removed at its expiry during an outage. Readiness is false while a local check fails (no or unreadable projected token, past `exp`, wrong `aud` or `sub`) or the token file cannot be written. Startup is unchanged: it passes only when a current token is on disk with at least the margin left (it holds the agent at first start only). Liveness is unchanged (the loop ticked within its bound). | H8's readiness clause, and 3.8's "the loss is signaled by readiness". |
| C3 | **The log line**: one structured record per line on standard output; the five kinds (`start`, `config_refused`, `attempt`, `token_removed`, `stop`) with the fields below; the closed `failure_class` list; nothing from the list of what squawk never writes. `last_success` is kept across restarts in squawk's own volume (3.6). Probes write nothing to the log; a probe's output is at most a fixed code from the same lists. | The 1.0 field list of H9. |
| C4 | **No interval between two trade attempts exceeds 5 minutes, jitter included**: the re-trade timer and the back-off cap are both bounded so. | H6 and H7's unbounded fraction and cap. |

### C3's line kinds and fields

Every line carries `time`, `event`, `squawk_version` and `contract_version`. The remaining fields by
kind:

| `event` | When | Further fields |
|---|---|---|
| `start` | Once, at process start. | `last_success` (from squawk's own volume, or `none`) |
| `config_refused` | At start, if a platform-set value is missing or malformed; squawk then exits. | `config_item`, one of `token_endpoint`, `ca_bundle`, `expected_audience`, `expected_subject`. Never the value itself. |
| `attempt` | Once per trade attempt, success or failure, at least every 5 minutes. | `outcome` (`success`, `failure`); `failure_class` (failure only); `http_status` (only when the endpoint answered); `oauth_error` (RFC 6749 section 5.2's token-endpoint codes, `server_error`, `temporarily_unavailable`, else `other`; only on an error answer); `retry_count`; `expires_in` (seconds, success only); `next_attempt`; `last_success` (or `none` before the first success) |
| `token_removed` | When an outage outlasts the access token and squawk removes it at its expiry. | `last_success` |
| `stop` | At clean termination. | `last_success` |

**`failure_class`, closed list**: `no_token_file`, `token_unreadable`, `token_expired`,
`audience_mismatch`, `subject_mismatch` (the local checks); `dns`, `connect`, `timeout`, `tls`
(transport); `http_error` (the endpoint answered other than success; see `http_status` and
`oauth_error`); `bad_response` (an unparsable answer, or one with no token); `write_failed` (the token
file could not be written). Any new class is a contract change.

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
- Debug or verbose output of any kind: no level widens the line.
