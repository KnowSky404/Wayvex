# Beta.2 · tested Linux archive matrix

Revision 1 · [WVX-014](https://github.com/KnowSky404/Wayvex/issues/75) · base `b3c67e2`

Use the B1–B3 archive results only for the [two pinned, unsigned archives](beta1-baseline.md#b3--trial-readiness-and-outstanding-work)
on trusted, isolated x86-64 GNU Linux. Beta.2 names the qualification
milestone. It introduces no new binary, network permissions or installer.

## B3 · results

| User space | glibc | Clean Alpha.3 | Clean Alpha.4 | Upgrade 3 → 4 | Rollback 4 → 3 |
| --- | --- | --- | --- | --- | --- |
| Debian 13.7 cloud workspace | 2.41 | Pass | Pass | Pass | Pass |
| Ubuntu 24.04.5 LTS container | 2.39 | Pass | Pass | Pass | Pass |
| Debian 12 container | 2.36 | Blocked | Blocked | Not run | Not run |

All three used the same x86-64 Linux 6.18.64 kernel. Containers ran with
networking disabled except for loopback. The Ubuntu result covers its
user space on that kernel. It does not qualify a separate Ubuntu kernel.
No other CPU, operating system, system service or package manager was tested.

Both Debian 12 proxy binaries failed at startup with missing
`GLIBC_2.38` (exit 1). Both offline binaries printed the expected version.
A working offline version check alone cannot qualify a distribution.
Keep the existing installation on incompatible hosts. Do not replace the
system C library. See the [Debian 12 source trial](#debian-12-source-builds)
for a local build option. A [separate packaging trial](#debian-12-archive-trial)
tested a newer revision on both Debian versions. See also the
[Alpha.4 builds at 5874664](#alpha4-builds-at-5874664) for a comparison
of the same source built on each platform.

## B1 · verify inputs

Use a trusted local directory containing both unmodified tarballs.
Compare their SHA-256 values with the approved handoff. Trust the reviewed
checkout independently. An unsigned checksum alone cannot authenticate a
publisher. Use Python 3.11+, GNU tar and GNU coreutils, a private executable
temporary filesystem and a trusted tool path. Do not run as a system installer.

```sh
python3 -B scripts/test_platform_failures.py
python3 -B scripts/test_platform_install.py "$ARCHIVE_DIRECTORY"
```

The first command uses only synthetic files. It verifies that incomplete
slots, damaged archives, modified rollback binaries, unsafe links and
failed replacement leave the current installation intact. The second is
opt-in and runs actual binaries on owned loopback. It verifies a private
copy before extraction, rejects malformed lines and mismatches in the
internal SHA256SUMS and checks both executable versions before switching.
Only the two reviewed archive digests are accepted.

## B2 · lifecycle

Start with an empty private directory for Alpha.4. Repeat in another empty
directory for Alpha.3, upgrade to Alpha.4 and restore the retained Alpha.3
slot. A single writer switches both executables together through a relative
`current` link and atomic rename. The harness records both executable
digests in memory after checking the extracted files. Before every switch,
including rollback, it compares both files with that original record.
On mismatch it stops without changing `current`. Each step checks both
versions, policy validation and a direct explanation, then checks and inspects the
proxy configuration. Require HTTP 200 for the allowed target, 403 with zero
connections to the denied target and a clean proxy shutdown. Expect four
pass lines in order (4, 3, 4, 3) and exit zero.

Each step uses fresh synthetic ports and a version-compatible configuration.
Alpha.4 explicitly denies the second grant by policy. Alpha.3 omits that grant.
Stop the old process before switching and keep reload and statistics signals
disabled across rollback. The harness deletes its temporary installation
on exit. If any step fails, stop qualification and retain the last reviewed
binary and matching configuration outside the rehearsal.

## Reproduce the container checks

The Ubuntu image was `ubuntu@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09`.
The Debian 12 negative control was
`python@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2`
(3.12 slim bookworm). For Ubuntu, mount the latter image's Python test
driver only (bin/python3.12, lib/libpython3.12.so.1.0 and lib/python3.12
from /usr/local) read-only under /opt/python. Wayvex uses Ubuntu's own
dynamic loader and libraries. No library search overrides are needed.

Place both archives, `test_platform_install.py` and `test_first_use.py`
in a dedicated read-only input directory. Use the pinned local Ubuntu image
as `$IMAGE` with no external endpoints.

```sh
docker run --rm --network none -v "$INPUTS:/inputs:ro" -v "$DRIVER:/opt/python:ro" \
  "$IMAGE" /opt/python/bin/python3.12 -B /inputs/test_platform_install.py /inputs
```

## Debian 12 source builds

If the proxy reports a missing `GLIBC_2.38`, keep the current installation
intact. On a trusted, isolated Debian 12 x86-64 GNU host, build both programs
locally in a fresh directory. Keep the system C library unchanged. A binary
built against a newer glibc can require symbols unavailable on this host.

Start at a verified source root with the [pinned tools and prefetched
dependencies](../proxy/README.md#build-and-run). Use a private executable
temporary filesystem. Run once per revision and retain each output path.

```sh
set -eu
out=$(mktemp -d)
cargo build --release --frozen --target-dir "$out/offline"
cargo build --release --frozen --manifest-path proxy/Cargo.toml --target-dir "$out/proxy"
for binary in "$out/offline/release/wayvex" "$out/proxy/release/wayvex"
do
  "$binary" --version
  "$binary" validate tests/fixtures/policy.wvx
  "$binary" explain tests/fixtures/policy.wvx host office.example
done
printf '%s\n' "$out"
```

Check both versions against the source, require `valid` and compare the
explanations. Set `new` and `old` to the printed Alpha.4 and Alpha.2
directories. From the newer checkout run the [single-build trials and
A67 recovery rehearsal](releases.md#automated-first-use) with Python 3.11+.

```sh
set -eu
candidate="${new:?}/proxy/release/wayvex"
previous="${old:?}/proxy/release/wayvex"
python3 -B scripts/test_first_use.py --smoke "$previous"
python3 -B scripts/test_first_use.py --smoke "$candidate"
python3 -B scripts/test_first_use.py "$candidate" "$previous"
```

Retain both old executables and their matching configuration.
Stop the proxy and disable reload and statistics signals
before downgrading. Never roll back to revoked permissions.

### Scope of the source trial

The [source trial](https://github.com/KnowSky404/Wayvex/commit/4e949aad05a25ccffdf9e16b05d59692540a136b79b6316145c0f349e8fd2f05)
used main at `4e949aa` (Alpha.4) and the Alpha.2 tag at `658aa38`.
Both were built in separate network-disabled x86-64 containers using
`python@sha256:1881c05f01b230414fa4b1fc23f0ac4890a34d1ebdfddbf8e06324dc0bf02ff3`
with Rust and Cargo 1.100.1, GCC 12.2.0, binutils 2.40 and glibc 2.36.
The test host used Linux 6.18.64. The runtime was the separate Debian 12
slim image [pinned above](#reproduce-the-container-checks), with Python 3.12
and only loopback available.

All four executables reported the expected versions, validated the fixture
and selected `west` for `office.example`. The highest GLIBC version in
each ELF version table was 2.34. Both proxies passed the HTTP 200/403
trial. A67 confirmed Alpha.4 rejected a missing policy and the Alpha.2
proxy recovered with its matching configuration on the same listener.

The published Alpha.2 proxy and the separate [Alpha.4 archive candidate](https://github.com/KnowSky404/Wayvex/issues/77#issuecomment-8185185414)
both failed `--version` with missing `GLIBC_2.38` and exit 1 on that same
runtime. These source checks do not qualify any archive, installer,
earlier glibc version or other kernel.

## Debian 12 archive trial

The build host matters even when the version string is unchanged.
Two clean checkouts of [`c8beee3`](https://github.com/KnowSky404/Wayvex/commit/c8beee3bcd254bd977889d87f056c37fb68ea0e79def78887a1ab6898704aa03)
produced byte-identical unsigned Alpha.4 archives using the
[package procedure](../proxy/PACKAGING.md) in the network-disabled
Debian 12 build image above. Git 2.56.1 ran with its own loader and libraries
for repository checks. Compilation used the image's GCC 12.2.0, binutils
2.40 and glibc 2.36 with Rust and Cargo 1.100.1.

The archive was 2,456,211 bytes with SHA-256
`508cf7567927196230daf299834934084b461b5b0e6c3dce9b6fdbb9416896b5`.
Both executables required at most `GLIBC_2.34` in their version needs
tables. The record, packaged sources, native library digest and crate
notices matched the second build.

On the separate Debian 12 slim runtime and Debian 13.7 host, the extracted
pair passed 60 CLI tests per platform. The proxy passed the HTTP 200/403
trial and A67 rollback on both. Recovery used a locally built Alpha.2 on
Debian 12 and the published Alpha.2 on Debian 13. Both hosts shared Linux
6.18.64.

This trial covers only the digest above. It leaves the historical matrix
unchanged. No glibc 2.34 runtime, installer or new release was tested.

## Alpha.4 builds at 5874664

Two independent checkouts of [`5874664`](https://github.com/KnowSky404/Wayvex/commit/587466414cdd7d4ddbb00fb2dcb506be5b41820e52c2026f5abd2c03646c363c)
produced identical binaries and archives **within each build environment**
using Rust 1.100.1. These unsigned local builds have the same filename and
version. Keep them in separate directories. The published Alpha.2 proxy
still requires a newer glibc than Debian 12 provides.

| Build environment | Highest GLIBC requirement, proxy / offline | Archive SHA-256 |
| --- | --- | --- |
| Debian 12.15, GCC 12.2 | 2.34 / 2.34 | `28a13d68187124223fb9a8e2b4752e8e846beae0afc0e508409a18b557aaf704` |
| Debian 13.7, GCC 14.2 | 2.38 / 2.34 | `ad801161bb3bae61b6eca45e7f08b2a592bc3105c5a4aff06459713386308ff3` |

On Debian 12, use the Debian 12 build. The pair passed 60 packaged CLI
tests, first use and rollback to a locally built Alpha.2 in a separate
network-disabled Debian 12 container. On Debian 13, both pairs passed
60 CLI tests each and both proxies passed all 124 [loopback tests](../proxy/ACCEPTANCE.md)
and rollback to Alpha.2 and Alpha.3. Each proxy also passed the
[128 recovery cycles and 16 idle periods](beta1-baseline.md#optional-recovery-checks).
The full loopback suite ran on Debian 13 only. A symbol requirement alone
cannot qualify an untested runtime.

Follow the [package procedure](../proxy/PACKAGING.md#verify-and-exercise)
with an independently recorded digest. Run `check_archive.py` before
extraction and `check_alpha.py` with `--rust-docs` against the verified
toolchain afterwards. The inventory at this revision covers 126 payload
files plus SHA256SUMS. These checks do not authenticate the publisher or
extend the earlier Beta.2 matrix.
