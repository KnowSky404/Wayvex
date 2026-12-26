# A04 · Local build evidence recheck · B1

Base `66db83b7ffb461d79087a0483d4f74e05af8aaff491dd15493c74257569b5bde`. C2/R3.
The [existing reporter](../releases.md#optional-local-build-evidence)
can record arbitrary labels alongside inert bytes. A stale or contradictory
report should be detectable before a reviewer relies on it. Add a local
consistency comparison to the same tool. No promotion, policy, CI, build,
tag, dependency or runtime change. A01–A04 remain open.

## Interface

```sh
python3 -B scripts/report_build.py --recheck debug x86_64-unknown-linux-gnu 0.1.0 < saved.json
```

Use the same trusted, quiescent Linux checkout, Python 3.11+, Git and
default Cargo paths as the reporter. Keep the original report independently
and supply the expected profile, target and version separately. Only
synthetic fixtures for acceptance. The comparison is optional and local.
The supplied report, labels and checkout are not independent trust roots.

- **B1.1** Preserve the original three-argument report format and behavior.
  The new mode takes exactly four arguments, with literal `--recheck` first.
  Accept only `debug` or `release`, a target from B1.3, and the exact
  committed package version including build metadata. Apply the existing
  Wayvex manifest and unique local lock version checks to the same committed
  tree as the report, independent of working changes. Share the lock rule
  without changing source preflight semantics.
- **B1.2** Read at most 4097 bytes of finite binary stdin. Require 1–4096
  bytes identical to the freshly generated canonical report, including the
  final LF. Compare bytes directly without parsing supplied JSON. This
  includes exact HEAD, tree, Rust channel pin, lock SHA-256, relative
  path, size, file SHA-256, both claims and false provenance flag. Reject
  changed, missing, duplicate, unknown or reordered fields, extra lines,
  noncanonical encodings and self-asserted trust. No input path from JSON.
- **B1.3** For recheck only, require a regular artifact of at most 256 MiB
  before hashing. Preserve the existing bounded streaming, no-follow and
  identity checks. Inspect the first 64 bytes from the same stream hashed
  for the report, without a second open. Require ELF magic, 64-bit class,
  little-endian data, both ELF versions 1, header size 64, type EXEC or DYN,
  and machine 62 for `x86_64-unknown-linux-gnu` or 183 for
  `aarch64-unknown-linux-gnu`. Require a 56-byte program header entry
  size, count 1–65534 and table offset at least 64 with the entire table
  within file bounds. This limited screen detects contradictory headers.
  Do not follow offsets, decode payload, load, run or modify the artifact.
  The labels are comparison profiles only. ELF fields can be forged.
- **B1.4** Exit 0 only for matching local evidence in this mode. Emit one
  deterministic canonical JSON line with the original report fields plus
  `comparison` containing exactly `record_matches: true`, integer
  `elf_machine`, string `committed_version` and four false booleans
  `artifact_version_verified`, `target_abi_verified`, `signature_verified`
  and `release_approved`. Stderr empty. Reject any recheck error with
  exit 1, empty stdout and only `build evidence rejected` plus LF on
  stderr. Discard results on any concurrent change. Retain separate
  checkout, history, tag, build-input, compiler, platform, executable
  identity, signature, review and approval checks.
- **B1.5** Exercise the actual entry point in disposable local SHA-256
  repositories. Include both machines, version and lock drift despite
  matching reports, artifact replacement, malformed header and report,
  size limits, no execution or writes, fixed rejection and old report
  compatibility. Run existing suites, frozen checks, CLI parity and
  preflight on the exact merge preview.

Lead owns this spec, docs/releases.md, scripts/report_build.py and the
shared rule extraction in scripts/check_release.py. QA owns only
scripts/test_recheck_build.py in a separate worktree. Independent design,
code and security review required. On drift stop and investigate. Preserve
prior evidence. Revert these changes as a unit to use the manual checklist.
