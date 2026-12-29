# Beta.2 · tested Linux archive matrix

Revision 1 · [WVX-014](https://github.com/KnowSky404/Wayvex/issues/75) · base `b3c67e2`

Use these results only for the [two pinned, unsigned archives](beta1-baseline.md#b3--trial-readiness-and-outstanding-work)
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
system C library. Retest separately built archives before claiming support.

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
slots, damaged archives, unsafe links and failed replacement leave the
current installation intact. The second is opt-in and runs actual binaries
on owned loopback. It verifies a private copy before extraction, checks
the internal SHA256SUMS and checks both executable versions before switching.
Only the two reviewed archive digests are accepted.

## B2 · lifecycle

Start with an empty private directory for Alpha.4. Repeat in another empty
directory for Alpha.3, upgrade to Alpha.4 and restore the retained Alpha.3
slot. A single writer switches both executables together through a relative
`current` link and atomic rename. Each step checks both versions, policy
validation and a direct explanation, then checks and inspects the proxy
configuration. Require HTTP 200 for the allowed target, 403 with zero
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
