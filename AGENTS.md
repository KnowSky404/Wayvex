# Working on Wayvex

Adopted [Manifest](https://github.com/KnowSky404/Manifest/tree/6843ce62c8daf4ef272bf3e6bad585b012dca64c)
profiles base, cli and network in network-dev. Review any updates explicitly.

- Start a short branch from verified upstream main. Preserve existing work.
  Record scope, base, risk and acceptance before coding. On resume reconcile
  the handoff with Git and rerun checks affected by changes to code or base.
- Keep Wayvex independent of Ordo. Use synthetic offline inputs only.
  No protocols, network access, capture, scanning, live profiles or providers.
  Keep credentials and private data out of code, tests and logs.
- Use the pinned Rust toolchain. Run `cargo fmt --all --check`,
  `cargo clippy --workspace --all-targets --frozen -- -D warnings`,
  `cargo test --workspace --frozen` and `cargo build --workspace --frozen`.
  Smoke test with `cargo run --frozen -- --help`.
- For releases follow [Manifest §6](https://github.com/KnowSky404/Manifest/blob/b6a1fd6f8857e8bfa564b4e92aa69079eebafa51/docs/AI_NATIVE_DEVELOPMENT_WORKFLOW.md#6-candidate-and-release-management)
  and [the local checklist](docs/releases.md). Run
  `python3 -B scripts/test_check_release.py` and
  `python3 -B scripts/check_release.py`. Check proposed tags with `--tag vVERSION`.
  Use strict SemVer from Cargo.toml, review compatibility manually and preserve
  published history. Get separate approval for tagging and signing.
- Review staged changes and affected context before atomic Conventional Commits.
  Record results, findings, fixes, commits and blockers. Require CI on the
  current integration candidate and remote review for runtime or policy changes.
- R0 docs need relevant checks. R1 small changes need scoped tests.
  R2 features need the affected suite, CLI acceptance and rollback notes.
  Review security implications at every level. R3 trust or critical CI changes
  also require independent local and security reviews, full failure-path tests,
  isolated acceptance and explicit recovery steps.
- Stop integration on missing evidence or unresolved safety or correctness
  blockers. Escalate unresolved issues after 0/2/3/3 full review rounds
  for R0/R1/R2/R3. Never bypass gates. Get separate authorization for push,
  PR, merge, destructive changes, release, publication or deployment.
