# squawk

squawk is a small sidecar that trades a workload's projected Kubernetes service-account
token for a short-lived access token from an OAuth 2.0 token endpoint (a client-credentials
request carrying the projected token as a JWT-bearer client assertion), and writes that
access token to a file for a secrets agent in the same pod to log in with.

It holds no standing credential, never sees a secret value, opens no listening socket and
logs only fixed fields.

**Status: under construction; not released.** There is no published image or binary yet.

Changes come by pull request.
