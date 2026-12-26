# Reference archive consistency · R1

Base `a90f71355981c8b7902e47a36856550e1cdb95d05b950f70d30a61125f5ad82f`. C2/R3.
This is a read-only aid for the [reference peer](reference-peer.md)
precondition to A03. A checksum match alone cannot authorize a peer.
No trust policy, runtime, distribution or release gate changes. A01–A04 stay open.

## What the publisher establishes

The [tag ref](https://api.github.com/repos/XTLS/Xray-core/git/ref/tags/v26.11.9)
points directly to [commit 676eaf66f8f05d4d558ee7a74b4736623d3feeb9](https://api.github.com/repos/XTLS/Xray-core/git/commits/676eaf66f8f05d4d558ee7a74b4736623d3feeb9).
GitHub reports valid commit verification. There is no separate signed tag
object here. The [XTLS/Xray-core release record](https://api.github.com/repos/XTLS/Xray-core/releases/tags/v26.11.9)
observed for this revision has ID 438773896, `immutable: false` and 64
assets, all ZIPs and digest files. The Linux ZIP (asset 726356726) has
the size and SHA-256 recorded in the reference review. Its companion
`.dgst` (726356699) and the ZIP list `github-actions[bot]` as uploader.
The [workflow](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/.github/workflows/release.yml#L266-L288)
uses unkeyed digests and uploads both files. No executable signature or
build attestation was identified in that workflow or asset list. This
does not establish absence in another registry. No external attestation
service was queried.

The workflow selects a moving Go patch, disables VCS stamping and
packages cached data. To reconsider, independently verify a trusted
publisher/builder signature and build predicate binding the exact release,
full revision, workflow and resolved inputs to this executable or to a
verified archive containing it. Alternatively reproduce the executable
independently with recorded toolchain, modules, flags, platform and
build label and compare bytes. Audit bundled data separately. A release
digest, uploader, commit signature, embedded version or self-asserted
verification flag cannot substitute. Review trust roots, freshness,
revocation, dependencies and notices separately before any use.

## Frozen contract

Python 3.11+ standard library, trusted checkout and finite inert input.
Only synthetic fixtures in this batch. No peer acquisition or execution.
The lead owns this spec and `scripts/check_reference.py`. Independent
QA owns `scripts/test_check_reference.py` in a separate worktree.
The trusted pin is fixed in reviewed source from the reference table.
No user-defined pins, configuration, URL, file path, signatures or trust
switch. For a future separately authorized offline check, supply five
positional claims in order and ZIP bytes on standard input.

```text
python3 -I -B scripts/check_reference.py XTLS/Xray-core v26.11.9 676eaf66f8f05d4d558ee7a74b4736623d3feeb9 linux/amd64 Xray-linux-64.zip
```

- **R1.1** Match the five exact case-sensitive strings before reading.
  Refuse missing, extra or changed claims. They select a pin only.
  Read at most the pinned size plus one byte. Check exact length and
  archive SHA-256 before handing any bytes to the ZIP reader.
- **R1.2** Require the exact five distinct regular member names, byte
  counts and SHA-256 values in the [static check](reference-peer.md#static-archive-check),
  including the uncompressed `xray` bytes. Reject aliases, paths, truncating
  names, directories, links, encryption, unknown compression outside store
  and deflate, unexpected members, corrupt reads and size or digest drift.
  Compare original and effective names. Check metadata before member reads,
  read to EOF with CRC checking in chunks of at most 64 KiB. Respect
  24 MiB archive, 48 MiB per file and 96 MiB total ceilings. Never extract
  to disk, load, execute, fetch, or emit contents. The exact archive pin
  bounds the parser's input to a previously inspected object. This is
  not a validator for arbitrary ZIP dialects or a means of approving new pins.
- **R1.3** No successful exit. On mismatch, bad claims, malformed data
  or read error return 1 and `reference rejected`. Only when all claims
  and bytes match return 2 and `pins match, build provenance unverified`.
  Emit one fixed line on stderr, empty stdout. No raw exceptions, secrets
  or paths. Reject any other outcome operationally. Neither result verifies
  publisher identity, source binding, platform semantics or interoperability.
- **R1.4** Test with in-memory synthetic archives, changing only private
  constants in tests to exercise inner checks. The test interface is
  `check_reference.check(claims, stream) -> int` with a list of strings
  and binary reader, returning the same codes without output. Constants
  `CLAIMS` (tuple), `ARCHIVE` (size, lowercase SHA-256) and `MEMBERS`
  (name to size/digest pair) have no override at the entry point.
  Check published pins independently, rejection before parsing, all five
  claims, unsafe inventory, content drift even with a matching outer
  digest, read failure, bounded reads, fixed output and no implicit trust.
  Run `python3 -B scripts/test_check_reference.py`, frozen checks, CLI
  parity and preflight on the provisional merge.

On drift, quarantine the observation and review primary evidence from
scratch. Never update expected values from rejected input. Revert the
checker, tests and contract together and retain the existing manual hold.
