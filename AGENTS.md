# Working on Wayvex

Adopted [Manifest](https://github.com/KnowSky404/Manifest/tree/7a08e933a59b5ef65061a83779473468bebb269a)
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
- Keep Wayvex independent of Ordo. Use synthetic offline inputs only.
  No protocols, network access, capture, scanning, live profiles or providers.
  Keep credentials and private data out of code, tests and logs.
- Use the pinned Rust toolchain. Run `cargo fmt --all --check`,
  `cargo clippy --workspace --all-targets --frozen -- -D warnings`,
  `cargo test --workspace --frozen` and `cargo build --workspace --frozen`.
  Smoke test with `cargo run --frozen -- --help`.
- For releases follow [Manifest §6](https://github.com/KnowSky404/Manifest/blob/7a08e933a59b5ef65061a83779473468bebb269a/docs/AI_NATIVE_DEVELOPMENT_WORKFLOW.md#6-candidate-and-release-management)
  and [the local checklist](docs/releases.md). Run
  `python3 -B scripts/test_check_release.py` and
  `python3 -B scripts/check_release.py`. Check proposed tags with `--tag vVERSION`.
  Use strict SemVer from Cargo.toml, review compatibility manually and preserve
  published history. Get separate approval for tagging and signing.
- Review staged changes and affected context before atomic Conventional Commits.
  Record results, findings, fixes, commits and blockers. Require CI on the
  current integration candidate and remote review for R1–R3 and any
  runtime or policy change.
- R0 docs need relevant checks. R1 small changes need scoped tests.
  R2 features need the affected suite, CLI acceptance and rollback notes.
  Review security implications at every level. R3 trust or critical CI changes
  also require independent local and security reviews, full failure-path tests,
  isolated acceptance and explicit recovery steps.
- Stop integration on missing evidence or unresolved safety or correctness
  blockers. Escalate unresolved issues after 0/2/3/3 full review rounds
  for R0/R1/R2/R3. Never bypass gates. Get separate authorization for push,
  PR, merge, destructive changes, release, publication or deployment.
