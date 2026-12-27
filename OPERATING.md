# Operating squawk

For someone operating squawk from outside the pod: what healthy looks like, what each failure
means and what to check first, and what never to do. The requirements and the contract with the
pod around squawk are in [CONTRACT.md](CONTRACT.md); the configuration, timings and probes are in
the [README](README.md). Everything below is read from squawk's log line (one JSON object per
line on standard output) and from the pod's state; squawk opens no socket and has nothing else to
ask.

## A stale pod stays ready

Read this first. Once a pod has started, **its readiness never falls because squawk cannot
trade**: not on a failed trade, a failed local check, a failed write, or the access token's
removal. The workload keeps running on the secrets the agent already rendered, and the pod
stays ready. This is deliberate (CONTRACT.md H8, H14, 3.8): an outage of the authorization server
must not take every workload out of service.

So **readiness is not where staleness shows. Alert on a long gap without a successful trade**:
`last_success` (a number, the Unix time in seconds of the pod's most recent successful trade, in
every line) not advancing, and `attempt` lines with `"outcome":"failure"` in a row.

**Alert on `token_removed` too, and read the token's removal from that line, never from the gap's
length.** squawk removes the access token on disk once the expiry it goes by has passed, and then
writes the `token_removed` line. A running squawk goes by the expiry it holds in memory; after its
container restarts, it goes by the one its own volume holds, which can be an earlier one when a
write to that volume had failed. That expiry is never later than the token's own, and can be
earlier, so the removal can come sooner than the token's lifetime. squawk tries the removal at the
first tick of its loop at or after that expiry. A removal that fails is tried again at later ticks,
as long as that expiry stands: an attempt that writes a new token meanwhile replaces the file and
sets a new expiry. So the removal, and its line, can come later than the expiry, or not at all. No
line names that expiry, and the token on disk may not be the one the last `"outcome":"success"` line
describes (an attempt logged `write_failed` can still have written its token), so neither a gap
longer than an `expires_in` once seen nor a shorter one says whether the token is still there. Until
a `token_removed` line, the last token squawk wrote may still be on disk. The line proves that the
file was gone at that moment, and no more: a later attempt can write a new token and still log
`write_failed`, when only the record of its success failed, so a token can be on disk again before
any `"outcome":"success"` line. One removal writes no line: when squawk's container starts, it tries
once to remove a token file whose expiry its own volume does not record.

## What healthy looks like

- **Trade cadence.** One `attempt` line with `"outcome":"success"` per trade, the next trade due
  between 0.5 and 0.7 of the returned `expires_in` after the last one's start, but no later than
  `expires_in` less the margin (the larger of 30 s and a fifth of `expires_in`), no later than 260
  s, and no sooner than 10 s, the 10 s floor prevailing (README, Timings: an `expires_in` of 300 s
  gives 150 s to 210 s, one of 600 s gives 260 s, one of 30 s gives 10 s). That is when it is due,
  not to the second when it starts: it never starts before the last attempt has ended, and squawk's
  own writes and wake-ups can delay it. Attempts are never more than 5 minutes apart while those
  writes and wake-ups take no more than 10 s. `next_attempt` in each line says when the next one is
  due; `retry_count` is `0`.
- **`last_success`** advancing with each success, never `0` after the pod's first success. It is the
  pod's, not the container's: a restarted squawk container's `start` line carries the pod's earlier
  success.
- **Versions.** Every line carries `squawk_version` and `contract_version`; they should be the ones
  the platform pinned, and the image should run by digest, never by a tag.
- **Render cadence.** The store's agent beside squawk logs in with the access token and renders the
  workload's secrets, its sentinel file last; its own log shows each render. A healthy pod shows
  squawk's successes and the agent's renders both continuing.
- **Probes.** squawk's startup, readiness and liveness probes pass. Liveness reads only squawk's own
  loop (it ticked within 60 s, counted by the kernel's monotonic clock), never the endpoint, the
  machine's time or its sleep, so a failing liveness probe means squawk's loop itself is stuck.

## Failure classes

An `attempt` line with `"outcome":"failure"` carries one `failure_class` from this closed list. It
never carries the values compared, the endpoint's text, an address or an error message: the class,
`http_status` and `oauth_error` are all there is, by design. What to check first, in order:

| Class | What it means | Check first |
|---|---|---|
| `no_token_file` | The projected service-account token is not at its path. Nothing was sent. | The pod's projected token volume: present, mounted whole (never by sub-path) in squawk's container, at the path `SQUAWK_ASSERTION_PATH` names. |
| `token_unreadable` | The file is there but could not be read or is not a token squawk can read: empty, too large, not a JWT, or no `exp`. Nothing was sent. | The file's ownership and mode against squawk's user; that the volume holds the projected service-account token and nothing else. |
| `token_expired` | The projected token is past its `exp`, on disk or by the time it would have been sent, when a slow read or connection outlasted it. The token was not sent. | The kubelet's rotation of projected tokens on that node (the kubelet's health), the volume's `expirationSeconds`, and the node's clock. |
| `audience_mismatch` | The projected token's `aud` is not exactly `SQUAWK_EXPECTED_AUDIENCE`. Nothing was sent. | The platform-set values: the audience the projected volume requests against the expected audience; one of them is wrong. |
| `subject_mismatch` | The projected token's `sub` is not exactly `SQUAWK_EXPECTED_SUBJECT`. Nothing was sent. | The platform-set values: the pod's service account and namespace against the expected subject. |
| `dns` | The token endpoint's host name did not resolve. | The host in `SQUAWK_TOKEN_ENDPOINT`; the cluster's DNS; the pod's network policy allowing DNS. |
| `connect` | No connection to the token endpoint: refused, unreachable, reset, or another transport failure. | The network path to the authorization server: the pod's egress policy, any ingress or proxy in front of the server, and the server's health. |
| `timeout` | No complete answer within the bound on one attempt (30 s for reading the projected token and the request together). A 200 answer that had begun and was cut off by the bound is here too; the line carries no `http_status`. | The authorization server's health and latency, then the network path to it. |
| `tls` | TLS to the token endpoint failed, most often certificate verification. squawk never skips verification. A bundle file that is missing or malformed while squawk runs is here too; nothing was sent. | `SQUAWK_CA_BUNDLE`: that it is there, holds nothing but whole certificates (no other text), and holds the issuing chain of the endpoint's current certificate (after a certificate or CA rotation it may not; squawk reads the file for every attempt, so a corrected one counts from the next, with no restart); that the URL's host name is one the certificate names; anything intercepting TLS on the path. |
| `http_error` | The endpoint answered with a status other than 200; `http_status` and `oauth_error` say how. An error answer cut off by the attempt's bound is here too, with `oauth_error` `other`. | `oauth_error`: `invalid_client` or `unauthorized_client` point at the authorization server's client and its trust of the cluster's token issuer; `invalid_grant` at the projected token (its issuer, audience or age); `server_error` or `temporarily_unavailable`, or a 5xx with `other`, at the server's health; a 4xx with `other` at a proxy answering in its place. |
| `bad_response` | A 200 answer squawk could not use: not JSON, no access token, an `expires_in` that is missing or out of range, or a token whose lifetime, counted from the attempt's start, was over when the answer arrived. | That the URL is the token endpoint itself and not a page in front of it; the lifetime the server gives access tokens against how long its answers take. |
| `write_failed` | squawk could not write the access token to the token volume, or could not record the success in its own volume. When the token could not be written, the token on disk is the earlier one, if any; when only the record failed, it is the new one, and the success is not counted. Either way squawk tries to remove it once the expiry it goes by has passed, unless a later attempt has replaced it; that expiry can be earlier than the token's own, and the removal can come later than it (see "A stale pod stays ready"). | The token volume and squawk's own volume: both mounted in squawk's container, writable (the root filesystem is read-only by design; the volumes are not), and with room. |

Two lines that are not `attempt` lines also need an operator:

- **`config_refused`** at start, with `config_item` naming one of `token_endpoint`, `ca_bundle`,
  `expected_audience` or `expected_subject`: a platform-set value is missing or malformed, and squawk
  exits with status 2. Fix that value; the line never shows it.
- **`token_removed`**: squawk removed the access token, at or after the expiry it went by, and the
  file was gone at that moment. It does not by itself prove an outage as long as the token's
  lifetime: that expiry can be earlier than the token's own. A later attempt can write a new token,
  even one logged `write_failed`. See "A stale pod stays ready" above.

## When squawk crashes

squawk's output is its log line and nothing else. Its first act is to take standard output for that
line alone and to point standard output and standard error, for everything else in the process, at the
null device, because the text a library or a crash writes can hold a token or a configuration value.
What that costs you:

- **A crash leaves no trace.** It shows as the container ending with exit status 2 with no `stop` line
  and no `config_refused` line (a refused configuration also exits 2, and says so in its line). `SIGQUIT`
  ends squawk the same way, with no dump.
- **Go's debug settings show nothing.** `GODEBUG` in squawk's container does not help you look inside it.
  Do not set it, nor any other of Go's own variables; one that Go refuses ends the container with
  status 2 and no line at all.
- **Exit status 3** means squawk could not take its output at start (the container has no `/dev/null`),
  or whatever read its output went away. squawk does not run without its log line.

**One exception, by time and cause: whatever the Go runtime and its libraries write to standard
error before squawk's first statement.** No Go program can stop it from inside. What is known to
cause it is the platform's to set on squawk's container, never the workload owner's: Go's own
environment variables (`GODEBUG`, `GOMEMLIMIT`, `GOGC`, `GOMAXPROCS`, `GOTRACEBACK`), or too little
memory or too few threads for Go to start. By then squawk has read no file, no token and no address.
The platform's validating policy refuses a pod that sets any of these variables on squawk's
container.

To find the cause of a crash, reproduce it outside the pod, against a test endpoint with test tokens.

## What never to do

- **Never mount a token anywhere else**: not the projected token in another container, not by
  sub-path (squawk reads it afresh each time because the kubelet swaps it), and not squawk's token
  volume in any container but squawk's and the agent's.
- **Never skip TLS verification**, and never replace `SQUAWK_CA_BUNDLE` with a system-wide bundle.
  squawk has no option to skip it; do not put a proxy in front that does.
- **Never count on the bundle alone to end trust in an authority that may have been abused.** The next
  attempt, at most 5 minutes after the change, goes by the new bundle if it can read it. If the mount
  hangs, squawk goes on with the bundle it read last, and no line says so: the old trust lasts until a
  read begun after the change has ended and its result has been handed to squawk's loop. A read that
  ends in the same instant as an attempt's wait may count from the next attempt only, so that instant
  costs one attempt at the most. Make the pods again. A new
  pod never has the old trust, but it must itself be able to read the bundle: where the mount hangs or
  the file is malformed, it does not start.
- **Never copy a token out of the pod**, for debugging or otherwise: not with `exec`, not by a copy,
  not into a ticket. The log line was made so that diagnosis needs none of it.
- **Never edit squawk's own volume** (`state.json`) or delete its files to clear an alert: it holds
  the pod's `last_success` and the recorded expiry of the token on disk.
- **Never add a listener, a proxy or a debug mode**: squawk has none, and the pod shares one network
  namespace with the workload.
