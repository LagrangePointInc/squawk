# Contributing to squawk

- **Changes come by pull request** into `main`, with the `ci` check passing. No force pushes to
  `main`, and no deletion of it.
- **No secrets, keys, certificates or real endpoints in tests or fixtures.** Tests make their
  certificate authority, server certificates and tokens at run time, and talk only to `127.0.0.1`,
  `localhost` and names under `example.com` or `.test`.
- **squawk's output is fixed fields only.** Every byte squawk writes goes through
  `internal/logline`, which accepts only closed codes, numbers and timestamps. Do not add a way for
  text to reach it; a new line kind, field or failure class is a contract change.
- **A change to the contract's section 3 (the pair's contract) raises the contract version** in
  `CONTRACT.md` and in `internal/logline`.
- **The Go toolchain is pinned exactly** by the `toolchain` line in `go.mod`, and CI builds with that
  version and checks it. A toolchain move is its own change.
- **A change to token handling gets an independent review** before it merges (CONTRACT.md 5.4).
- **The Go standard library only**, unless a dependency's license and security advisories are read
  and recorded in the pull request first. CI actions are pinned by full commit SHA.
- **Every new behavior has a test that fails without it**, and every check that a test relies on has
  a positive control that shows the check can fail.
