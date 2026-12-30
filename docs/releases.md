# Wayvex release checks

The offline and opt-in proxy binaries share one release line. The
authoritative version is `[package].version` in the root `Cargo.toml`.
Before building, the source check requires exact agreement including
prerelease and build identifiers across these inputs.

| File | Required local identity |
| --- | --- |
| `Cargo.toml` | `wayvex`, `publish = false` |
| `Cargo.lock` | One matching local `wayvex` entry |
| `proxy/Cargo.toml` | `wayvex-proxy`, `publish = false`, local `wayvex` dependency at `..` |
| `proxy/Cargo.lock` | Exactly one local entry each for `wayvex` and `wayvex-proxy` |

Update both workspaces together. Inspect both lock diffs and retain the
frozen builds to verify dependency resolution. Historical base comparisons
read the root version so commits predating the proxy remain comparable.
A matching version grants no permission to publish.

Synthetic health revisions and the v1 input format have separate lifecycles.
There is no live network beta. Private experiments remain outside the release line.
No Windows, macOS, mobile, package registry or installer channel is
qualified. Define and review any future platform build numbers separately.

## Distribution status

See [signature verification and maintenance](distribution.md) for the
proposed signed archive procedure and current preview support limits.

## Beta.2 platform verification

See the [tested platform matrix](beta2-platforms.md) for private archive
installation, upgrade and rollback. The milestone does not publish a build.

## Fourth Alpha preview

[0.2.0-alpha.4](https://github.com/KnowSky404/Wayvex/releases/tag/v0.2.0-alpha.4) adds [local control signals](specs/alpha4-runtime.md) to
the optional Linux proxy. Existing files need no migration. SIGHUP now
requests replacement and SIGUSR1 prints totals. Review supervisor signals
before upgrading. Disable both signals before restoring either earlier
version and its matching files. Use the [archive guide](../proxy/ALPHA.md)
for the public build and retain Alpha.2 for recovery.

## Third Alpha candidate (historical)

0.2.0-alpha.3 adds check and inspect to the optional proxy CLI. The
default CLI, existing proxy commands, file grammar and network boundary
are unchanged. Verify both binaries and retain the published Alpha.2
configuration and binary for recovery. No tag or publication is implied.

## Automated first use

Use a trusted, isolated Linux x86-64 GNU host with Python 3.11+ and no real
credentials. Follow the [package procedure](../proxy/PACKAGING.md) and
verify each unsigned archive against a separately recorded digest before
extracting into a private directory. Check the internal SHA256SUMS. Run
these opt-in commands from the repository root with the proxy executable
at the archive root. Both trials check each supported build with `serve`
without a file before opening any test sockets. If the script reports that
`candidate` or `previous` must be the proxy executable, check that path.
The package's `offline/wayvex` reports the same version but cannot serve requests.

### Try one build

```sh
python3 -B scripts/test_first_use.py --smoke /absolute/path/to/wayvex
```

Alpha.2, Alpha.3 and Alpha.4 support this trial. It writes a temporary
policy, confirms that `explain` identifies the blocking rule and runs
`check` and `inspect` where available (Alpha.3+). Two local test peers
exercise the proxy. Expect HTTP 200 with `pong` and HTTP 403 with no
connection to the denied peer. `Smoke passed` also confirms clean shutdown.
On failure, check the reported stage, executable path and availability of
127.0.0.1 and 127.0.0.2 in the isolated environment. This trial does
not test recovery or count toward Beta.1.

### Rehearse an upgrade and rollback (A67)

Set `candidate` and `previous` to the two verified package directories.

```sh
python3 -B scripts/test_first_use.py "$candidate/wayvex" "$previous/wayvex"
```

Pass requires the expected versions, successful check and inspect while
the port is occupied, HTTP 200 for the allowed target, HTTP 403 and zero
connections to the denied target and clean termination. The rehearsal then
removes the referenced policy. Both `check` and `serve` must exit 3 with
empty stdout, only `invalid proxy configuration` on stderr and no connection
to either peer (RC1). After restoring the previous binary and its matching
configuration, repeat both HTTP checks on the same listener and stop
cleanly (RC2). For public upgrades use Alpha.4 with the retained
[Alpha.2 release](https://github.com/KnowSky404/Wayvex/releases/tag/v0.2.0-alpha.2).
Alpha.3 was private. Testers with that archive can also rehearse Alpha.4
to Alpha.3 and Alpha.3 to Alpha.2. A failure returns nonzero.
Stop on failure and follow the [safety plan](specs/alpha3-safety.md).
This rehearsal does not count toward the [Beta.1 trials](https://github.com/KnowSky404/Wayvex/issues/81).

### Recover from a failed upgrade

Before switching, retain the verified previous binary pair and a private
snapshot of its configuration and every referenced file. Confirm the old
policy still enforces current restrictions. If it would restore revoked
access, keep the service stopped until a safe configuration is reviewed.

1. Stop the failed instance. Keep traffic paused and confirm the listener
   is free. Preserve the last known good files separately from staging.
2. Restore both previous executables and the matching configuration tree
   together, including relative policy paths. Disable newer signal controls.
   Verify checksums and both versions. Run `check` with the restored proxy
   when available (Alpha.3 onward).
3. Start the restored proxy in isolation. Verify the expected allow and
   deny decisions with owned loopback peers before resuming use. On any
   mismatch, stop and follow the [safety plan](specs/alpha3-safety.md).
   Repeat the failed upgrade in isolation before trying again.

## Second Alpha candidate (historical)

The proposed 0.2.0-alpha.2 follows the published 0.2.0-alpha.1 and
precedes 0.2.0. This compatible addition to the same prerelease line
enables [explicit loopback DNS grants](specs/alpha2-dns.md) in the opt-in
TCP proxy. Existing configurations need no migration. Local DNS stays
disabled without grants. The offline commands and v1 contract are unchanged.
Both manifests and all three local lock entries must agree. Both binaries
belong to one release unit. To roll back, stop the proxy and restore the
reviewed Alpha.1 binary and its matching configuration without DNS grants.

For this candidate run the [package procedure](../proxy/PACKAGING.md) after
the read-only preflight. The [Alpha scope and recovery guide](../proxy/ALPHA.md)
describes the exact platform and limitations. A provisional merge run
cannot replace verification of the actual integrated revision.

## Choose the version manually

The public contract covers the commands and arguments in the [README](../README.md),
the v1 text grammar and validation rules, routing order, freshness and
fail-closed behavior, stdout and stderr formats, bounded trace and exit codes.
Review all changes since the last stable release on this line, or the entire
contract before the first release. Record the highest impact, rationale and
any breaking changes and migration steps in the PR. Commit types are hints.

| Highest impact | Initial development (0.y.z) | Stable (1.0.0 and later) |
| --- | --- | --- |
| Incompatible change | Increase minor, reset patch | Increase major, reset minor and patch |
| Compatible functionality or public deprecation | Increase minor, reset patch | Increase minor, reset patch |
| Compatible fixes alone | Increase patch | Increase patch |

Choose 1.0.0 for the first stable public commitment. No automated check
decides compatibility. Review prerelease promotion against the same stable
baseline, including changes across earlier previews.

## Read-only preflight

Use Python 3.11+ (standard library), Git with SHA-256 support and a complete
checkout with current tags. No installation, credentials or network calls
are needed by the checker. Before merge, run from the root of the
[verified candidate](../README.md#assign-and-integrate) in Codex Cloud.
Confirm the complete tag inventory against upstream. Verify that
`origin/main` still resolves to the recorded live target SHA and first
parent of the candidate. Supply `LIVE_BASE` and `PR_HEAD` from independently
verified current upstream refs as full lowercase SHA-256 IDs. Run this
block in a fresh shell on the clean provisional merge. Stop on any error.

```sh
set -eu
BASE_SHA=$(git rev-parse --verify refs/remotes/origin/main)
test "$BASE_SHA" = "${LIVE_BASE:?}"
parents=$(git show -s --format=%P HEAD)
test "$parents" = "$BASE_SHA ${PR_HEAD:?}"
expected=$(git merge-tree --write-tree "$BASE_SHA" "$PR_HEAD")
actual=$(git rev-parse HEAD^{tree})
test "$actual" = "$expected"
changes=$(git status --porcelain)
test -z "$changes"
python3 -B scripts/test_check_release.py
python3 -B scripts/check_release.py
python3 -B scripts/check_release.py --base "$BASE_SHA"
```

The source check validates strict SemVer 2.0.0, manifest and lock identity,
and history. Ordinary development can carry the exact latest tagged version.
Use the live target as the comparison base even when the branch forked
from an older revision. On main pushes, **Rust checks** verifies
the event commit and compares against the previous main SHA. A changed source
version triggers candidate checks with the proposed tag derived from it.
A changed version must outrank the base even before the first tag. A
missing base or shallow history fails the check.

Before any separately authorized tag, verify the actual proposed spelling
even when the source version has not changed. Set `PROPOSED_VERSION` to
the reviewed, unreleased manifest version. This dry run creates no ref.
The published Alpha.4 tag will fail this check by design.

```sh
python3 -B scripts/check_release.py --tag "v${PROPOSED_VERSION:?}"
```

- Use exactly `v<VERSION>` for Git tags. Only tags take the lowercase
  `v`. Use strict `MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]` everywhere
  else. Numeric core and numeric prerelease fields disallow leading zeros.
  Prerelease identifiers compare numerically or by ASCII with numeric first.
  For example, `1.2.0-rc.2 < 1.2.0-rc.10 < 1.2.0`.
- Every proposed tag must outrank **all** prior release tags. Build metadata
  is ignored for precedence, so changing only metadata cannot create another
  release. Exact identity checks include metadata. The local checker cannot
  detect omitted remote tags. Compare the complete inventory with upstream
  before acceptance and again before tagging. Stop on missing or moved refs.
- Preserve all historical tags, releases and assets. Unclassified or
  malformed tags block checks. Inventory the original refs, review their
  scope and precedence mapping with the Owner, and test an explicit migration
  rule before resuming. Never rewrite, delete, overwrite or retag history.
- If a root `CHANGELOG.md` exists, the first release heading must be exactly
  `## [VERSION]` after an optional `## [Unreleased]`. For each future
  artifact supply `--artifact-version` with the exact version independently
  read from its build metadata alongside `--tag`. The checker compares that
  value only. Verify actual filenames, target, metadata, provenance, sizes,
  SHA-256 digests, signatures and tag-to-commit association separately.
  Block distribution if required metadata or verification is missing.

### Optional local candidate cross-check

For a repeatable local snapshot, record `CANDIDATE` as the full provisional
commit ID at creation. After the required preflight above, keep the same
verified inputs and the independent `expected` output from the successful
clean merge calculation. Never substitute the candidate's own tree ID.
The existing `merge-tree --write-tree` step can create Git objects. The
helper only compares local evidence and does not recompute the merge.

```sh
python3 -B scripts/test_check_candidate.py
python3 -B scripts/check_candidate.py --base "$LIVE_BASE" --head "$PR_HEAD" \
  --candidate "${CANDIDATE:?}" --tree "${expected:?}"
```

Use a trusted, quiescent, complete Linux checkout at its root with trusted
Git, local configuration and reviewed scripts. Git must support
`--no-lazy-fetch`. The helper ignores inherited `GIT_*` settings, global and
system Git config and replacement objects. It disables lazy fetching,
optional locks, transports and the filesystem monitor. The tests create
refs only inside disposable repositories.

Exit 0 reports the four matching IDs. The helper checks local `origin/main`,
`HEAD`, exact ordered parents, the supplied tree, the ordinary stage-zero
index and raw regular file bytes and executable bits. It rejects shallow
history, hidden tracking flags, symlinks, submodules, transformed bytes
and non-ignored untracked files. It stops before reading the index if the
worktree Git directory contains any `sharedindex.*` file, even a stale one.
Reading a split index can refresh these timestamps. Use a fresh unsplit
checkout. Ignored outputs are outside this comparison.
Use a fresh isolated checkout for builds. Stop on any failure or input
change and repeat verification on a clean candidate.

This is a local observation only. The helper cannot establish input
provenance, remote freshness, complete history or tag inventory, detect
concurrent changes reliably, or grant approval. All existing preflight,
review and authorization requirements still apply.

## Acceptance and recovery

PRE means isolated candidate acceptance. A SemVer suffix such as `-rc.1`
describes version precedence and cannot establish acceptance. After the
[required premerge checks and reviews](../AGENTS.md) and applicable
main push CI, verify a clean integrated candidate using the frozen build, tests and
synthetic CLI smoke checks. Record SHA, tree, toolchain, lockfile, target,
inputs, artifact digest when present and actual outcomes. Repeat affected
checks if base, code, dependencies, configuration or build inputs change.

Keep release, signing, tagging, publication and deployment separately
authorized. This preflight grants none of them. Release only a verified
integrated revision. Retain recovery and migration instructions and the
previous verified build. Stop on any failed gate. For an authorized release,
verify the delivered version and rerun CLI acceptance. On failure halt
rollout, restore the prior compatible build or prepare a higher corrective
version. Preserve published bytes and report the outcome.

### Test the packaged CLI

Run the same offline suites against both delivered executables. Start at
the matching verified source revision with its pinned Rust toolchain and
Python 3.11+. Set `PACKAGE` to the path of the trusted, verified
extracted directory. Use a private executable temporary filesystem.

```sh
python3 -B - "${PACKAGE:?}" <<'PY'
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib

package = Path(sys.argv[1]).resolve(strict=True)
version = tomllib.loads(Path("Cargo.toml").read_text(encoding="utf-8"))["package"]["version"]
with tempfile.TemporaryDirectory() as out:
    runner = Path(out) / "runner"
    for role in ("wayvex", "offline/wayvex"):
        print(role, flush=True)
        env = dict(os.environ, CARGO_BIN_EXE_wayvex=str(package / role),
                   CARGO_PKG_VERSION=version, CARGO_TARGET_TMPDIR=out)
        for suite in ("cli", "cli_policy", "cli_trace"):
            subprocess.run(["rustc", "--edition=2024", "--test", f"tests/{suite}.rs",
                            "-o", runner], env=env, check=True)
            subprocess.run([runner], check=True)
PY
```

Only the test runners are compiled. Each embeds the executable path so
tests that change directories still use the selected binary. Require all
six runs to pass (30 tests per executable at the RC baseline). Keep the
[proxy acceptance](../proxy/ACCEPTANCE.md) separate.

### Optional local build evidence

From the root of a trusted, quiescent Linux checkout, after a frozen build,
use the following example with the actual declared target and version.
Use Python 3.11+ and Git with SHA-256 and `--no-lazy-fetch` support.
Supply only public labels. The first argument selects `target/debug/wayvex`
or `target/release/wayvex` in the default native Cargo layout.

```sh
python3 -B scripts/test_report_build.py
python3 -B scripts/report_build.py debug x86_64-unknown-linux-gnu 0.2.0-alpha.4
```

The reporter writes one deterministic JSON line to stdout.

- `committed_source` records local HEAD, its tree, the committed Rust
  channel pin and SHA-256 of the committed `Cargo.lock` bytes. Staged and
  working changes are excluded. Keep the separate clean checkout checks.
- `local_file` records the relative path, byte count and SHA-256 of the
  existing file. The reporter reads it without execution or modification.
  A missing, empty, non-regular or symlinked output, detected file change
  or observed HEAD movement fails the report. Discard evidence on any
  error or concurrent change. This snapshot cannot detect all races.
- `unverified_claims` contains the supplied target label and SemVer.
  `build_provenance_verified` is always false. Matching digests identify
  bytes only. Record actual compiler, target, build commands, flags,
  environment and outcomes independently. Verify architecture, version,
  source-to-build provenance and signatures separately.

The reporter uses the candidate helper's read-only Git invocation. It
does not fetch, build, write Git state, verify approval or change any gate.

### Recheck a saved local report

To detect changed inputs or a contradictory machine label, use the
[optional comparison](specs/build-recheck.md) from the same trusted
checkout. Supply the expected labels independently and keep the original
canonical report intact outside the checkout.

```sh
python3 -B scripts/test_recheck_build.py
python3 -B scripts/report_build.py --recheck debug x86_64-unknown-linux-gnu 0.2.0-alpha.4 < saved.json
```

Exit 0 means the local report still matches byte for byte. The version
label must match the committed manifest and lock. This mode checks the
ELF64 little-endian header machine for `x86_64-unknown-linux-gnu` or
`aarch64-unknown-linux-gnu` in the same stream it hashes. Limits are
4096 bytes for the report and 256 MiB for the file. The extra
`comparison` object records the machine number and committed version.
It keeps artifact version, target ABI, signature and approval unverified.
Headers can be forged. A match cannot establish build provenance or
platform support. Retain all separate checks above. On any failure or
concurrent change, stop and investigate before replacing evidence.

This release-only adoption follows
[Manifest workflow §6](https://github.com/KnowSky404/Manifest/blob/b6a1fd6f8857e8bfa564b4e92aa69079eebafa51/docs/AI_NATIVE_DEVELOPMENT_WORKFLOW.md#6-candidate-and-release-management)
and the [initialization standard](https://github.com/KnowSky404/Manifest/blob/b6a1fd6f8857e8bfa564b4e92aa69079eebafa51/docs/PROJECT_INITIALIZATION.md)
at `b6a1fd6f8857e8bfa564b4e92aa69079eebafa51`. Review updates explicitly.
