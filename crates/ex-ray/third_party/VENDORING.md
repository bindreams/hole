# Vendoring

Two dependencies are vendored in-tree as
[git-subrepo](https://github.com/ingydotnet/git-subrepo) clones so ex-ray can
patch them for ECH robustness without waiting on upstream. Both are the build
truth via `go.mod` `replace` directives.

## `v2ray-core/` — pinned **v5.52.0** ([v2fly/v2ray-core](https://github.com/v2fly/v2ray-core))

Patched so ex-ray's TLS engine survives real-world ECH:

- `retry_configs` re-dial and a fail-closed gate on the standard engine;
- the **uTLS** fingerprint-mimicry engine carries ECH (so SNI concealment composes
  with a mimicked ClientHello), routed through the same fail-closed gate + retry.

### The ECH patch in v2ray-core

- **Fail-closed gate.** Client dials build their TLS config through `(*tls.Config).GetTLSConfigForClient` (ECH-capable
  transports) or `GetTLSConfigForUnsupportedClient` (engines that cannot do ECH: hysteria2, and the uTLS
  presets whose ClientHello cannot carry an ECH extension).
  Both ask `echRefusal`, which aborts a dial whose ECH lookup failed, and under `RequireEch` every dial without an ECH
  config, so a failure never sends the real SNI in cleartext. The second also aborts when there is an ECH config its
  engine would drop. Server listeners keep calling bare `GetTLSConfig`.

- **`retry_configs` recovery (RFC 9849).** On an `*tls.ECHRejectionError`, `DialClientWithECHRetry` retries once with the
  server-provided configs and refreshes the ECH cache through `RefreshECHCache`. It is wired for tcp, websocket, http, uTLS
  and the `transportcommon` transports (httpupgrade and request-assembly); quic does the same with its own
  `dialQUICWithECHRetry`. gRPC has no `security.Engine` seam, so it is not wired; hysteria2 cannot do ECH.

- **ECH lookup cache.** `QueryRecord` keeps each DoH answer, a config or "none", for its TTL (the minimum over the
  records it is made of, or RFC 2308's negative TTL when the domain has no HTTPS record), refreshes it in the background from half the TTL on, and keeps serving the last answer while refreshes
  fail, so no dial waits on a lookup that has to travel through the tunnel. `PrefetchECH` makes the first lookup before
  ex-ray reports ready, and its error ends the start.

### What guards the patches on a bump

The `ex-ray-tests` target (`cargo xtask run ex-ray-tests`) runs the gate, refuse and `retry_configs` Go tests and a
fake-TLS-server reject-then-accept test, so a bump that drops or breaks the ECH patch fails CI. golangci-lint excludes
the vendored tree, so this lane, not the linter, is the guard.

`TestDialSystemAppliesKeepAlive` guards the two behaviours the `tcp-keepalive` option relies on: a registered dialer
controller still reaches the socket's file descriptor, and `SocketConfig`'s keepalive fields still suppress Go's own
post-connect defaults. A bump that breaks either fails CI instead of silently restoring Go's default keepalive.

## `utls/` — pinned **v1.8.2** ([refraction-networking/utls](https://github.com/refraction-networking/utls))

Patched so an ECH-rejection retry can succeed. On rejection, uTLS v1.8.2 verifies
the presented outer certificate against `config.ServerName` (the concealed inner
name) instead of the outer public_name, so it always aborts with a
`CertificateVerificationError` and never surfaces the `*utls.ECHRejectionError`
the `retry_configs` recovery needs — the uTLS ECH retry is dead against any real
rejecting server. The one-line patch restores stdlib's behavior (verify against
`c.serverName`, the public_name) in `handshake_client.go`'s ECH-rejected branch
only; the accepted-ECH branch still verifies the inner cert against the inner
name. This keeps outer-cert verification intact, so it is secure (no no-op /
skip-verify workaround): a forged rejection from an attacker without a valid
public_name cert still fails, and the retry that carries the real SNI is only
sent to an authenticated provider.

## Build truth

The in-tree copies are authoritative; nothing fetches the upstream modules or a
fork at build time. `crates/ex-ray/go.mod` (the main module for the binary)
redirects both:

```
replace github.com/v2fly/v2ray-core/v5    => ./third_party/v2ray-core
replace github.com/refraction-networking/utls => ./third_party/utls
```

Go only honors the *main* module's `replace` directives, and CI also builds
`v2ray-core` standalone (`cd third_party/v2ray-core && go test ./...`), so
`v2ray-core/go.mod` carries its own `replace ... => ../utls` for that invocation.
That second replace is a vendoring artifact, not part of the v2ray-core patch set.

Each subrepo's state (remote, upstream commit) lives in its `.gitrepo`. Both
trees are treated as pristine upstream code — excluded from this repo's linters
and formatters (`prek.toml` top-level `exclude`, `.golangci.yml`
`exclusions.paths`). Do not run our style tooling over them.

## The forks are mirrors, not dependencies

`bindreams/v2ray-core` and `bindreams/utls` GitHub forks exist **only** as review
and upstreaming surfaces. Neither is referenced by `go.mod` or on the build path.
Keeping a fork in sync is a manual step done when a patch is ready for review or
for proposing upstream.

## Sync workflow

When a patch lands here and you want it reviewed / upstreamed:

1. Extract the in-tree delta vs the pinned upstream (the commits on top of the pin;
   for utls, the `handshake_client.go` change — exclude the `go.mod` replace).
1. Apply that delta to a feature branch on the matching `bindreams/` fork.
1. Open a fork-internal PR (feature -> fork `main`) for human review.
1. If upstreaming, open a PR from the fork branch to the upstream repo.

One-directional and by hand; the fork is downstream of the subrepo, not the
other way around.

## Bumping a pinned version

This is automated: Renovate opens a PR bumping just the `branch =` line in
a `.gitrepo`, and Renovate arms auto-merge on it unconditionally (`.github/renovate.json`'s
`packageRules` entry for these files), the same way it arms every other
dependency group in this file — nothing vendor-specific decides *whether*
to arm, only *whether it's safe to actually merge* (the required checks
below). `.github/workflows/vendor-bump.yaml`
does the rest: `cargo xtask pull-subrepo` followed by
`cargo xtask finish-vendor-bump`, pushing further commits to the same PR.
It merges automatically once the pull was clean and the required checks
go green — including `cargo xtask check-vendoring-integrity` (part of the
`prek`/`Lint` check), which fails the merge structurally if a conflict
landed outside the auto-resolved `go.mod`/`go.sum`/`.github/workflows/*`
allowlist (the authoritative policy lives in `xtask/src/pull_subrepo.rs`'s
`is_auto_resolvable` — `go.mod` conflicts specifically are only
auto-resolved when doing so wouldn't drop a downstream-only `replace`
directive, like the one below) or if `VENDORING.md`/`go.mod` end up
inconsistent with `.gitrepo`. On a real conflict, `vendor-bump.yaml`
force-commits the conflicted tree exactly as git leaves it — real conflict
markers for a text conflict, but none at all for a delete/modify or
binary-content one, which git can't represent that way — and comments on
the PR. Auto-merge stays armed but can never fire: the required
`cargo xtask check-vendoring-integrity` check catches both shapes,
scanning for markers directly and, for the markerless ones, refusing the
`.vendor-conflict` sentinel every force-committed conflict also carries
(see the by-hand steps below).

`pull-subrepo`'s "nothing committed" guarantee on a real conflict is about
the pull attempt itself, not the whole run: if the routine squash-merge
parent fixup ran first, that's a separate, independently valid commit that
stays even if the pull then hits a real conflict.

To do it by hand (same tools the automation uses):

1. `cargo xtask pull-subrepo crates/ex-ray/third_party/<name> <new-tag>`.
   On a real conflict it stops uncommitted, exactly like `git pull`, and
   prints the temp worktree to resolve it in — `cd` there, fix the
   conflicts (`git status` to see them), `git add`, then
   `PREK_ALLOW_NO_CONFIG=1 git commit` (this worktree has no `prek.toml` of
   its own — a plain `git commit` fails under this repo's pre-commit hook),
   then from the repo root: `SKIP=check-vendoring-integrity git subrepo commit crates/ex-ray/third_party/<name>` — the `SKIP` is required if you have
   this repo's git hooks installed (the default): at this exact point
   `.gitrepo`'s `branch` names the new tag while this file and `go.mod`
   still name the old one (step 2 fixes that next), which the
   `check-vendoring-integrity` hook would otherwise correctly, but
   unhelpfully, reject.

   If you're instead picking up a PR whose conflicted tree was already
   force-committed unresolved — by `vendor-bump.yaml` in CI, or by a human
   running the same CI-only `cargo xtask force-commit-conflicted-subrepo` —
   it also carries a `.vendor-conflict` sentinel in the dep's own
   directory, listing every path left unmerged. `finish-vendor-bump`
   (step 2) clears it automatically once every listed path's content has
   genuinely changed since that commit — proof you actually touched it,
   not merely inherited whatever content the force-commit left in place.
   If any listed path is unchanged, it refuses and names that path in its
   error, and the sentinel stays. `check-vendoring-integrity` rejects the
   sentinel's mere presence, independent of any conflict markers — that's
   what blocks the merge for delete/modify and binary conflicts, which
   git leaves no markers to scan for.

   Your own resolution commit at this point (committing the actually-resolved
   vendored files, in the main worktree, before running `finish-vendor-bump`)
   also needs the `SKIP=check-vendoring-integrity` prefix — the sentinel is
   still present, so check 4 rejects a plain commit the same way. Run
   `SKIP=check-vendoring-integrity git commit ...` for it. `finish-vendor-bump`'s
   own commit step (step 2, below) does not do this for you: it's
   pathspec-scoped to `VENDORING.md`/`go.mod`/`go.sum`/the sentinel file
   itself, never the vendored files.

1. `cargo xtask finish-vendor-bump crates/ex-ray/third_party/<name> <name> <new-tag>`
   — updates this file's version note, bumps the outer `go.mod` require
   line and runs `go mod tidy`, and runs the same identity check
   `ci.yaml`'s "Test ex-ray (Go)" job runs (`build.yaml`'s `ex-ray-tests`
   target: `crates/ex-ray`'s own `go test ./...`, plus the scoped
   `transport/internet/{tls,quic,hysteria2,transportcommon}` test in the
   `v2ray-core` directory, unconditionally — including on a `utls` bump,
   since the ECH-retry patch's only coverage lives in that same scoped
   test), committing regardless of whether it passed.

1. `git push`. Auto-merge is already armed on the PR (Renovate arms it
   unconditionally at PR-creation time) and stays armed across your push,
   so nothing further is needed — it merges once
   the required checks (including `cargo xtask check-vendoring-integrity`)
   go green on your fix. If it somehow isn't armed, `gh pr merge --auto --squash <PR>` arms it yourself.
