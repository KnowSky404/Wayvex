# D5 · unsigned Linux candidate

This procedure packages the [fourth Alpha](ALPHA.md). The default build
is still offline. Cargo builds the explicit proxy separately with the
same version. Run the [release preflight](../docs/releases.md#read-only-preflight)
and verify the full Git SHA-256 IDs first. Stop on stale refs, failing
checks or an unexplained difference. Release requires the reviewed,
integrated revision and separate authorization.

## Inputs

- Use Git with SHA-256 and `--no-lazy-fetch` support. If the packager
  cannot read the HEAD tree, run `git --no-lazy-fetch --version`.
  Git 2.39.5 on Debian 12 rejects that option. Use a compatible Git for
  packaging and keep the offline checks enabled. If the command succeeds,
  verify the checkout and HEAD against the reviewed revision.
- Use trusted, complete and quiescent Linux x86-64 GNU worktrees. Keep
  Cargo configuration, outputs and overrides out of the checkout and
  its ancestors. Use simple absolute paths without whitespace, colons
  or equals signs. No global target directory is required.
- Verify Rust 1.100.1, Cargo and the native standard library against
  [the official distribution manifest](https://static.rust-lang.org/dist/channel-rust-1.100.1.toml).
  Record SHA-256 for the manifest, installed tools and downloaded
  components. The reference host uses Debian 13, GCC 14.2, binutils
  2.44, glibc 2.41 and Python 3.12.14. Record actual compiler, linker,
  archiver, system libraries and compression versions. A match on this
  host makes no claim for different hosts or compilers.
- Use the prefetched default crates.io sparse registry described in
  [the proxy build instructions](README.md#build-and-run). Check all
  archives, active features, RustSec, vendor records and license texts
  as described in [the dependency record](DEPENDENCIES.md).
  No fetching is part of the package script.

## Two builds

Set `CANDIDATE` to the verified commit ID and `CACHE` to the absolute
path of the prefetched Cargo home. From the repository root run

```sh
set -eu
work=$(mktemp -d)
git worktree add --detach "$work/first" "${CANDIDATE:?}"
git worktree add --detach "$work/other" "$CANDIDATE"
(cd "$work/first" && python3 -B scripts/package_alpha.py "${CACHE:?}" "$work/first-out")
(cd "$work/other" && python3 -B scripts/package_alpha.py "${CACHE:?}" "$work/second-out")
name=wayvex-0.2.0-alpha.4-x86_64-unknown-linux-gnu
for file in target/release/wayvex offline/release/wayvex "$name.tar.gz"
do
  cmp "$work/first-out/$file" "$work/second-out/$file"
  sha256sum "$work/first-out/$file"
done
```

Each invocation requires a new output directory. It copies only the
sparse index and verified lock archives into a new Cargo home. It builds
both targets with `--release --frozen` in a minimal environment. Rust
and C map private build paths at compile time. The two layouts exercise
both a shared filename prefix and unrelated sibling names because GCC
matches raw string prefixes.

In the proxy workspace Cargo 1.100.1 also hashes the absolute path of
the parent dependency into both local crate identities. Different
worktrees produced different symbols even with rustc path remapping.
For this frozen graph only, [the proxy build wrapper](../scripts/alpha_rustc.py)
replaces the single Cargo `-C metadata` value for each local crate with
its unique package name and version before invoking the same compiler.
All registry and native inputs keep their original flags. Repeat the
review on any dependency, workspace or compiler change. The offline
build does not use the wrapper.

The archive uses sorted regular files with fixed modes, zero timestamps
and numeric ownership. The packager reads back the staged archive and
compares each member with the build inventory before creating the final
name. Use a private output filesystem with hard link support. If packaging
fails, retry with a new output directory. Existing archives are preserved.
No executable is rewritten after linking. The independently recorded
commit and parents belong in the review handoff. BUILD.json uses the
tree ID so equivalent merge commits can reproduce identical bytes.

## Verify and exercise

Set `ARCHIVE_SHA256` to the lowercase SHA-256 recorded separately for the
reviewed build. Keep the files unchanged in a private directory with one
writer. Use regular files with one link and absolute paths without symlinks
or `..` components. Run the archive check from the trusted repository root
before extraction.

```sh
set -eu
python3 -B scripts/test_check_archive.py
python3 -B scripts/check_archive.py "$work/first-out/$name.tar.gz" "${ARCHIVE_SHA256:?}"
```

The checker reads at most 4 MiB plus one byte and verifies the digest before
decompressing a single gzip stream (16 MiB expanded limit). It compares
the sorted USTAR headers, file modes, padding and internal SHA256SUMS with
the [reviewed Alpha.4 inventory](../scripts/alpha4-files.txt) and file bytes.
The inventory lists every payload path except SHA256SUMS itself. Review
changes against the committed sources, Cargo build inputs and original
notices. Never regenerate it solely from the archive under test.

The check neither extracts files nor authenticates the publisher. Stop on
mismatch (exit 1) or incorrect usage (exit 2). Preserve the inputs and compare
with a fresh independent build. Review the contents for unexpected test data,
configuration, credentials and build caches before proceeding.

In a fresh private directory unpack only the verified local archive.
Pass both checkers a package directory without symlinks or `..` components.
If a parent component is reported (exit 1), use the full trusted path
from extraction. Neither checker prints the supplied path.

```sh
set -eu
mkdir "$work/check"
tar -xzf "$work/first-out/$name.tar.gz" -C "$work/check"
candidate="$work/check/$name"
(cd "$candidate" && sha256sum --check --strict SHA256SUMS)
python3 -B scripts/test_check_alpha.py
sysroot=$(rustc --print sysroot)
python3 -B scripts/check_alpha.py "$candidate" "${CANDIDATE:?}" \
  --build "$work/other" "$work/second-out" \
  --rust-docs "${sysroot:?}/share/doc/rust"
cmp "$candidate/wayvex" "$work/first-out/target/release/wayvex"
cmp "$candidate/offline/wayvex" "$work/first-out/offline/release/wayvex"
version=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$candidate/BUILD.json")
test "$version" = 0.2.0-alpha.4
python3 -B scripts/check_release.py
python3 -B scripts/test_package_alpha.py
```

For a future release, also run `python3 -B scripts/check_release.py --tag "v${PROPOSED_VERSION:?}" --artifact-version "$version"`
with the separately reviewed new version before tagging. The existing Alpha.4
tag cannot be proposed again.

Run the record check from the trusted repository root with the independently
reviewed full commit ID. It compares the recorded tree and version with that
commit. It also compares both packaged manifests and locks, the toolchain
pin, both copies of the license and the three top-level guides with the
committed files. In particular, the package README comes from
`proxy/ALPHA.md` and PROXY.md comes from `proxy/README.md`.
Both modes require the canonical REGISTRY.json (up to 64 KiB) and
compare every crate name, version and SHA-256 with the reviewed
proxy/Cargo.lock, including crates outside the active build graph.
The checker also verifies the target label, executable permissions, x86-64 ELF
headers and the two distinct file digests against their recorded roles.
It never executes package binaries. Stop on mismatch (exit 1) or incorrect
usage (exit 2). A match establishes consistency only. It cannot authenticate
the publisher or prove how the binaries were built.

Keep the second checkout and output in their original locations. With
`--build`, the checker compares both executable digests against that trusted
build. It also requires the AWS-LC static library name and SHA-256 in
BUILD.json to match the single provider archive under the second build's
`target/release/build/`. Keep that archive in place.
It reads the two Cargo `wayvex.d` files to check the exact inventory
under `source/` and compares each Rust file with the reviewed Git tree.
This assumes the pinned build's single-line dep-info format. Without
either option only the records, fixed files and packaged binaries are checked.

Keep the second output's `cache/` for `--build`. For every locked crate,
including inactive ones, the checker verifies the cached archive digest
before reading its normalized Cargo.toml. It checks the package name and
version and compares the declared license expression with REGISTRY.json
exactly. This checks the declaration only. Review license obligations
separately.

For each crate marked as built, the checker compares the sorted notice
list and packaged files with the cached originals, including nested notices such as
fiat-crypto. Each packaged crate notice must be a regular file with one
link. Inactive crates must list no notices. The Rust toolchain subtree
`notices/rust/` is checked separately.

With `--rust-docs`, the checker compares the complete packaged Rust notice
inventory and file digests with `COPYRIGHT-library.html` and `licenses/*.txt`
in the supplied directory. Use the complete, independently verified toolchain
outside the package. Use a path without symlinks or `..` components.
This option also works without a second build. If omitted, check the Rust
notices manually. On mismatch, keep both inputs, verify the toolchain
against the distribution manifest and rebuild in a fresh directory.

Confirm dynamic dependencies, built flags against the actual Cargo build
graph and the MPL source offer independently.
If omitting `--build`, compare the AWS-LC static library hash, license
declarations and crate notices manually. Record hashes and sizes
outside the package.

Before executing either binary, check the highest required GLIBC symbol
version in each against the oldest glibc in the proposed test matrix.
Use a verified, quiescent package directory, Python 3.11+ and GNU readelf
on a trusted PATH. This example checks the Debian 13 reference host.

```sh
python3 -B scripts/test_check_glibc.py
python3 -B scripts/check_glibc.py "$candidate" 2.41
```

The screen reads both x86-64 ELF files without running them. It compares
numeric versions in the GNU version needs table, excluding weak references.
Exit 0 means both fit the supplied baseline. Exit 1 with both versions
printed means at least one exceeds it. Exit 1 without a report means the
check could not complete. Check inputs and tool versions. Usage errors
return 2. The public Alpha.4 archive reports proxy 2.38 and offline
2.34. Testing against Debian 12 with `2.36` therefore fails. Stop
qualification for that target.
See the [Debian 12 source builds](../docs/beta2-platforms.md#debian-12-source-builds)
for an alternative. A pass still requires target runtime tests, including
other library dependencies, startup and recovery.

Run the [complete acceptance plan](ACCEPTANCE.md) with the extracted
`wayvex` as the binary argument to the plaintext, HTTPS, authentication,
legacy matrix, reload loopback, DNS loopback and DNS matrix Python suites. Repeat with
the debug build. Run the shutdown-during-load test, both session tests and the five explicit DNS transport
tests in the full checkout on owned loopback only. Check help,
validate and explain on both binaries. Verify that `offline/wayvex`
rejects `serve`, `check` and `inspect`. Run the [automated first-use trial](../docs/releases.md#automated-first-use). Follow the [recovery steps](ALPHA.md#recovery-and-source)
and repeat all affected checks on any changed input. Do not tag, sign,
publish or deploy as part of this procedure.
