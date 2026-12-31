# Working on Wayvex

Adopted [Manifest](https://github.com/KnowSky404/Manifest/tree/274c622dcc3a506d1fc68bd3301c6f2e333af6c0)
profiles base, cli and network in network-dev. Review any updates explicitly.

- Start a short branch from verified upstream main. Preserve existing work.
  One lead owns scope, progress, integration and delivery. Before coding,
  record scope and risk. Share the base SHA, spec revision, contract and
  stable acceptance IDs. On resume reconcile the handoff with Git and
  rerun checks affected by code or base changes.
- Assess [complexity](README.md#coordinate-offline-changes) C0–C3 separately
  from R0–R3 risk. For separable C2/C3 work, the lead delegates by default
  when supported and authorized. Only the lead delegates, one level deep,
  without expanding access. Record sequential fallback reasons and keep
  unmet gates blocking. Self-review never counts as independent review.
- [Assign](README.md#assign-and-integrate) dependencies, worktrees and
  allowed files. One concurrent writer per file across worktrees. Pause
  dependents on contract changes. Review handoffs, integrate in order
  and verify each ID on the combined result.
- [Phase 2](docs/specs/offline-core.md) permits general offline policy
  features B01–B06 in one package with library and CLI targets. Preserve
  v1 behavior and use synthetic inputs only. Keep file access in the CLI,
  the library free of I/O and both protocol exceptions private to tests.
  This scope grants no dependencies, network access, protocol integration
  or release authority. All Alpha gates remain in force.
- Keep Wayvex independent of Ordo. Existing commands, their fixtures and
  default checks remain offline and synthetic. The [first Alpha](docs/specs/alpha-runtime.md)
  supersedes the [deferred REALITY proposal](docs/specs/deferred-reality.md).
  After independent contract approval, limit implementation to the approved
  basic TCP proxy batches, reviewed dependencies and opt-in tests on owned
  loopback endpoints. Preserve strict TLS verification and the offline library.
  No TUN, interception, real accounts, external targets or peer engines
  in the Alpha scope.
  Keep the following earlier exceptions confined to their test modules.
  An independently approved [offline codec contract](docs/specs/offline-vless-codec.md)
  may separately permit only dependency-free in-memory VLESS framing over
  synthetic fixtures. That exception does not permit authentication, REALITY,
  networking, CLI changes, dependency changes or release, and cannot close A02.
  After independent local and remote code and security approval and merge
  of the [offline fixture contract](docs/specs/fixture-input.md#offline-prototype),
  a private `#[cfg(test)]` module may parse bounded synthetic fixture bytes
  and evaluate v1 policy in memory only. No dependencies, I/O, secret
  material, resolver, connector, protocol work, CLI changes or release.
  This separate exception cannot close A01 or A02.
  No scanning, packet capture, live or unowned targets, real service profiles
  or other protocols are in scope. Keep credentials and private data out of
  code, tests and logs. No default CI network access or review gate is lifted.
- One exception to the external-target and live-use restrictions above
  is the [controlled TCP pilot](docs/specs/network-pilot.md). After independent
  code and security review and merge of its contract, develop P1–P5 in the
  opt-in proxy workspace with offline and owned loopback tests. Keep the
  normal builds, Alpha fixtures and default CI unchanged. Hold all live
  trials until the separate P5 decisions and evidence for each stage.
  No broader protocol, dependency, release or deployment authority follows.
- Extend the opt-in pilot only under the independently reviewed and
  merged [routing contract](docs/specs/pilot-routing.md). Land D1–D4,
  R1–R4, T1–T3 and U1–U3 in order. Keep the original command modes isolated.
  Use controlled local fixtures and synthetic data. All P5 gates remain
  for operator infrastructure, including resolver and final egress review.
- A separate [public HTTPS check](docs/specs/public-check.md) permits
  S1–S3 only after independent review and merge of that scope. The
  exception to the ownership and live-use limits covers only the fixed
  public request and managed test path there. Keep it out of CI. It
  cannot approve other targets, private trials or general forwarding.
- After independent review and merge of the [daily client contract](docs/specs/daily-client.md),
  implement E1–E5 in order. Only that explicit personal profile may delegate
  exact names to an authorized HTTPS proxy for ordinary application use.
  This narrow exception to the ownership, numeric forwarding and live-use
  rules changes no older profile or P5 infrastructure trial. S4 separately
  extends the managed manual curl check to both listeners after its gates.
  Keep all automated checks offline or on owned loopback. No new protocols,
  unapproved credentials, system proxy changes, release or deployment.
- After independent code and security review and merge of the
  [two-host contract](docs/specs/two-host.md), implement F1 then F2 in the
  opt-in workspace. Only the dedicated, non-forwarding HTTPS origin may
  listen off loopback at the one approved P5 endpoint. Keep the proxy
  loopback-only, all development tests offline or on owned loopback and
  all live trials on hold pending the separate P5 and F0 decisions.
- Use the pinned Rust toolchain. Run `cargo fmt --all --check`,
  `cargo clippy --workspace --all-targets --frozen -- -D warnings`,
  `cargo test --workspace --frozen` and `cargo build --workspace --frozen`.
  Smoke test with `cargo run --frozen -- --help`.
- For releases follow [Manifest §6](https://github.com/KnowSky404/Manifest/blob/274c622dcc3a506d1fc68bd3301c6f2e333af6c0/docs/AI_NATIVE_DEVELOPMENT_WORKFLOW.md#6-candidate-and-release-management)
  and [the local checklist](docs/releases.md). Run
  `python3 -B scripts/test_check_release.py` and
  `python3 -B scripts/check_release.py`. Check proposed tags with `--tag vVERSION`.
  Use strict SemVer from Cargo.toml, review compatibility manually and preserve
  published history. Get separate approval for tagging and signing.
- Review staged changes and affected context before atomic Conventional Commits.
  Record results, findings, fixes, commits and blockers. Before every merge,
  run the pinned Rust checks above and the full [release preflight](docs/releases.md#read-only-preflight)
  locally in Codex Cloud on the [verified integration candidate](README.md#assign-and-integrate).
  Require independent local review and code and security coverage for that
  exact base and head. If a hosted reviewer fails to execute or cannot start,
  use the [review fallback](README.md#review-fallback). Never override an
  actionable finding, failed test, pending review or enforced check.
  PR Actions runs are neither automatic nor required.
- R0 docs need relevant checks. R1 small changes need scoped tests.
  R2 features need the affected suite, CLI acceptance and rollback notes.
  Review security implications at every level. R3 trust or critical CI changes
  also require independent local and security reviews, full failure-path tests,
  isolated acceptance and explicit recovery steps.
- Stop integration on missing evidence or unresolved safety or correctness
  blockers. Escalate unresolved issues after 0/2/3/3 full review rounds
  for R0/R1/R2/R3. Never bypass gates. Get separate authorization for push,
  PR, merge, destructive changes, release, publication or deployment.
