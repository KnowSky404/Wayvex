# Opt-in proxy dependency and notice record

Reviewed 2026-12-27 for Linux x86-64 GNU, Rust and Cargo 1.100.1.
[Cargo.toml](Cargo.toml) pins the direct crates. [Cargo.lock](Cargo.lock)
pins the complete graph, including platform and optional dependencies.
The root workspace still builds with an empty registry cache.

## Alpha.2 D3 · explicit DNS grants

The [DNS transaction](../docs/specs/alpha2-dns.md#dns-transaction) now
runs only for explicitly configured grants in the proxy workspace.
Promotion from the D2 test graph leaves the lock unchanged. The Linux
build adds six compiled packages to the 32 Alpha.1 inputs below. All 59
local registry archive SHA-256 values matched the lock, including all
51 original entries. The crates.io version metadata for the eight D2
additions, getrandom 0.4.4 and cfg-if 1.0.5 matched the checksums and
showed no yanked selection.

| Crate | Minimum Rust | License and role |
| --- | --- | --- |
| [domain 0.13.1](https://docs.rs/domain/0.13.1/domain/base/) | 1.87 | BSD-3-Clause. DNS message builder, compressed names and typed records |
| [octseq 0.6.1](https://docs.rs/octseq/0.6.1/octseq/) | 1.87 | BSD-3-Clause. Fixed-size name and query storage for domain |
| [getrandom 0.4.4](https://docs.rs/getrandom/0.4.4/getrandom/) | 1.85 | MIT or Apache-2.0. OS transaction IDs, already locked |
| jiff, jiff-core 1.1.1 | 1.85 | MIT or Unlicense. Transitive time support |
| jiff-static 1.1.1 | 1.85 | MIT or Unlicense. Inactive on this build |
| log 0.4.35 | 1.71 | MIT or Apache-2.0. Inactive |
| portable-atomic 1.15.0, portable-atomic-util 0.2.8 | 1.34, 1.36 | MIT or Apache-2.0. Inactive |

All three direct DNS dependencies disable defaults and request no
features. The Linux build graph adds domain → jiff → jiff-core and
domain → octseq. getrandom uses the existing libc and cfg-if 1.0.5
(MIT or Apache-2.0, Rust 1.32). Its build script checks memory sanitizer
configuration. No new native library, resolver service, system host lookup,
DNSSEC or alternate TLS implementation is enabled.

At the [RustSec revision](https://github.com/RustSec/advisory-db/tree/a2b2d223778c83426a56eee2f20ae3eb3127c50e)
[RUSTSEC-2026-0310](https://rustsec.org/advisories/RUSTSEC-2026-0310.html)
was the only record for the eight added names, getrandom and cfg-if. Its
[parser and resource fixes](https://github.com/NLnetLabs/domain/releases/tag/v0.12.3)
are in the patched range starting at 0.12.3. The public GitHub advisory
feeds for NLnetLabs/domain, NLnetLabs/octets, BurntSushi/jiff,
rust-random/getrandom, rust-lang/cfg-if, rust-lang/log and both taiki-e atomic projects
returned no entries on 2026-12-27. These checks cover published records
only. Preserve the full BSD-3-Clause LICENSE texts for domain and
octseq and the MIT texts for getrandom, cfg-if, jiff and jiff-core.
Repeat the advisory and notice checks on the exact release inputs.

Run the frozen proxy tests for offline vectors. On an isolated host with
owned IPv4 and IPv6 loopback, explicitly run the five UDP/TCP tests too.

```sh
cargo test --manifest-path proxy/Cargo.toml --target-dir proxy/target --frozen --bin wayvex -- --ignored dns::tests::loopback
```

## TLS choices

| Component | Locked version | Role and selected features |
| --- | --- | --- |
| [rustls](https://docs.rs/rustls/0.23.49/rustls/) | 0.23.49 | Stable 0.23 API, defaults off, std and aws_lc_rs. Explicit provider and TLS 1.3 builders |
| [tokio-rustls](https://docs.rs/tokio-rustls/0.26.6/tokio_rustls/) | 0.26.6 | Async TLS streams with defaults off. Flush after writes and use shutdown for close notification |
| [rustls-webpki](https://docs.rs/rustls-webpki/0.103.17/webpki/) | 0.103.17 | Standard rustls verifier with AWS-LC, std and alloc. Explicit roots and DNS/IP identities |
| [rustls-pki-types](https://docs.rs/rustls-pki-types/1.16.0/rustls_pki_types/) | 1.16.0 | Owned DER and reference identities |
| [aws-lc-rs](https://docs.rs/aws-lc-rs/1.20.0/aws_lc_rs/) | 1.20.0 | Rustls's default cryptographic provider, explicitly chosen. aws-lc-sys and prebuilt-nasm |
| [aws-lc-sys](https://docs.rs/aws-lc-sys/0.48.0/aws_lc_sys/) | 0.48.0 | Bundled AWS-LC native crypto with pre-generated bindings. prebuilt-nasm is for Windows |

No TLS 1.2, early-data, compression, logging, native roots or alternate
provider features were selected. No FIPS claim. The provider and verifier
come from the unmodified locked packages. No custom verifier or
cryptographic implementation is used. The optional ring 0.17.14 entry
is present in the lockfile and absent from the resolved feature graph.

## Build inputs and maintenance

The checked build used GCC 14.2, GNU ar 2.44 and the platform linker.
The [AWS-LC build](https://aws.github.io/aws-lc-rs/) used the packaged
C and assembly sources, universal_crypto.rs bindings and a static
libaws_lc_0_48_0_crypto.a. The cmake Rust helper is a build dependency.
No external CMake executable or bindgen was needed here. The debug
binary linked libc and libgcc_s dynamically. Recheck native requirements
for each toolchain and platform. Avoid system-library overrides.

The Alpha.1 Linux build graph has 32 external packages. In addition to the six
above it includes the following inputs, with versions in the lockfile.

- Tokio 1.55.0 supplies TCP, IO, signals, timers and the current-thread
  executor. Its supporting crates include bytes, errno, libc 0.2.192,
  mio, pin-project-lite, signal-hook-registry and socket2. Wayvex also
  uses libc flags to open files. httparse 1.10.1 parses HTTP syntax.
- once_cell, subtle, untrusted and zeroize support the TLS graph.
  Hop authentication directly pins [subtle 2.6.1](https://docs.rs/subtle/2.6.1/)
  for fixed-size comparisons and [zeroize 1.9.2](https://docs.rs/zeroize/1.9.2/)
  for loaded credentials and comparison buffers. Neither changes the
  locked versions used for TLS. [base64ct 1.8.3](https://docs.rs/base64ct/1.8.3/)
  supplies canonical padded Basic encoding with defaults off, no additional
  dependencies, build script or native code. It and zeroize offer MIT
  or Apache-2.0. Preserve their MIT notices.
- Build helpers include cc, cmake, dunce, find-msvc-tools, jobserver,
  pkg-config and shlex. Macro inputs include proc-macro2, quote, syn,
  tokio-macros and unicode-ident. In addition to macro execution, review
  build scripts in aws-lc-rs, aws-lc-sys, rustls, httparse, libc,
  proc-macro2 and quote before changing versions.

After a locked fetch, inspect the resolved features and native inputs
from the repository root.

```sh
cargo tree --manifest-path proxy/Cargo.toml --frozen -e features
cargo tree --manifest-path proxy/Cargo.toml --frozen --target all -i ring
cargo build --manifest-path proxy/Cargo.toml --target-dir proxy/target --frozen -vv
```

All 51 Alpha.1 registry archive SHA-256 values matched the lockfile. Compared
the locked versions to the non-withdrawn crate records in the
[RustSec snapshot](https://github.com/RustSec/advisory-db/tree/a2b2d223778c83426a56eee2f20ae3eb3127c50e).
Matching records were in patched or unaffected ranges, including the
2026 rustls 0346–0349, rustls-webpki 0382 and aws-lc-sys 0044–0048
records. RUSTSEC-2025-0010 excludes ring versions at or above 0.17.
This review covers published RustSec records only. The Wayvex proxy
maintainer must recheck RustSec, vendor advisories, native code, features,
checksums and licenses at each update and before release. AWS-LC fixes
can require a new aws-lc-sys minor line. Block affected builds, refresh
the lock, repeat both workspaces and isolated acceptance, and require
independent review.

The separate TLS fixtures used Python 3.12.14, Python ssl with OpenSSL
3.5.8, cryptography 50.0.0 and curl 8.14.1 with OpenSSL 3.5.7. These
test tools are outside the shipped dependency graph.

## Alpha.1 candidate advisory review

The 2026-12-27 BAP5 source review checked all 51 registry packages,
including 19 entries outside this Linux build. The cached sparse index
agreed with the lock checksums and showed no yanked selection. All 35
non-withdrawn RustSec entries for these crate names at the snapshot above
had a matching patched or unaffected range. This includes Tokio 0384 and
0386, fixed on the selected line before 1.55.0.

The review also checked public repository advisories for the 34 GitHub
projects identified by the package manifests, Rust and AWS-LC. The 40
returned records include unrelated packages in shared repositories.
The GitLab dunce release feed returned no entries. It provides less
information than a dedicated advisory feed. In particular, compare

- [AWS-LC 5.16.0](https://github.com/aws/aws-lc/security/advisories/GHSA-h63c-583w-4qfw)
  from the locked native header with the 5.7.0 fix, and
  [aws-lc-rs](https://github.com/aws/aws-lc-rs/security/advisories/GHSA-xv35-xp83-5wrf)
  with the fixes in 1.18.1 and aws-lc-sys 0.45.0.
- [Rustls](https://github.com/rustls/rustls/security/advisories)
  0.23.49 against 0.23.46 on the stable line, and
  [webpki](https://github.com/rustls/webpki/security/advisories)
  0.103.17 against the listed 0.103 fixes and RustSec 0382.
- [Tokio](https://github.com/tokio-rs/tokio/security/advisories/GHSA-5wjr-9356-4wc8)
  1.55.0 against 1.54.1.

No reviewed record identified an affected selection. Coverage depends on
published reports, version mappings and snapshot date. Recheck at the
integrated release revision and on any dependency or build change.

## Alpha.2 candidate advisory review

On 2026-12-27 UTC the D5 review matched all 59 locked registry archives
and cached index entries. None was marked yanked in that snapshot.
The 36 non-withdrawn RustSec entries for these names at the revision
above all matched patched or unaffected ranges, including domain 0.13.1.
The 42 public GitHub repository feeds (including Rust and AWS-LC)
returned the same 40 advisories as the Alpha.1 review. The separate
dunce release feed remained empty. Published reports can be incomplete.
Recheck these records on the integrated revision.

The Linux build uses 38 registry packages. Check all 68 crate notice
files and 13 Rust notices byte for byte, plus the MPL and 33 corresponding
source entries, including manifests and lockfiles.

## Notices before distribution

Keep Wayvex under MPL-2.0 and provide corresponding source information.
Collect actual copyright, permission and disclaimer texts from each
distributed package. The candidate packager includes the Linux
build inputs' license files, the Rust standard library notices, the root
MPL and the corresponding release sources. Independently check each
archive and its actual dependency inventory before distribution.

- Most Linux Rust packages offer MIT. Preserve those notices and the
  Unicode-3.0 terms for unicode-ident. Use the packaged CC0-1.0 for dunce, BSD-3-Clause
  for subtle and ISC for rustls-webpki and untrusted.
- Preserve the aws-lc-rs LICENSE and both the aws-lc-sys LICENSE and
  aws-lc/LICENSE in full, including inherited notices. These include
  ISC, Apache-2.0, MIT and BSD-3-Clause obligations. Retain applicable
  NOTICE files and Apache-2.0 license text.
- Recompute the inventory for any other platform or source bundle.
  In particular, bundling disabled ring sources adds Apache-2.0 and ISC
  notices. No artifact is approved for release.
