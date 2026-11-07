# The image holds the static binary and nothing else: no shell, no CA bundle
# (the token endpoint's issuing chain is mounted), no base image pulled.
# CI builds dist/squawk first (CGO_ENABLED=0, -trimpath) for the runner's
# architecture.
FROM scratch
COPY dist/squawk /squawk
# A numeric non-root user. The platform's securityContext sets the real UID
# (the one the secrets agent shares) and a read-only root filesystem.
USER 65532:65532
ENTRYPOINT ["/squawk"]
