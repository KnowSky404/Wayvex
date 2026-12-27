# HTTP CONNECT to Direct

This is the first slice of [BAP1](../docs/specs/alpha-runtime.md#ordered-acceptance).
Use only on a trusted, isolated host with synthetic data. Any local process
able to reach this unauthenticated listener can access the allowed ports.
Do not allow a sensitive service or an endpoint that can forward elsewhere.
No encryption is added by this listener. Tunnel contents are opaque.

## Build and run

From the repository root with the pinned Rust toolchain, prefetch the locked
crates once. The separate workspace keeps the root build and CI usable with
an empty registry cache. Use separate target directories for the two binaries.

```sh
cargo fetch --locked --manifest-path proxy/Cargo.toml
cargo build --frozen --manifest-path proxy/Cargo.toml --target-dir proxy/target
proxy/target/debug/wayvex serve proxy.conf
```

Example proxy.conf for an owned test server on 127.0.0.1 port 18080

```text
proxy 1
listen http 127.0.0.1:1080
allow 127.0.0.1:18080
default direct
```

Supply one listener and 1–128 unique allow entries. Use numeric loopback
addresses only, brackets for IPv6, decimal ports 1–65535 without leading
zeroes, and one ASCII space between tokens. Do not list the listener.
Replace the last line with `policy policy.wvx` to intersect the allowlist
with a v1 snapshot. Paths are relative to the configuration directory unless
absolute. Use trusted regular UTF-8 files up to 64 KiB each. At startup the
proxy evaluates each allowed IP against the same snapshot. Only Direct
survives. Reject, unavailable and unmapped routes deny without dialing.
Restart to reload. There is no DNS, proxy discovery, or second attempt.

Wait for `proxy ready` on stderr. Send HTTP/1.1 CONNECT with one matching
Host including port. No body framing, credentials or upgrades. Heads are
limited to 16 KiB and 64 fields. Other listener modes, HTTP forwarding,
proxy chains and hostnames remain unsupported. No system routes change.
The existing offline commands and help retain their exact output.

At most 32 sessions share the listener. Excess connections close immediately.
Setup has five seconds. Only successful payload writes refresh the 30-second
idle deadline. Each direction has a 16 KiB buffer. On Linux SIGINT or SIGTERM
stops admission, cancels setup and allows active tunnels two seconds to drain.
Exit codes for serve are 0 for normal stop, 1 for runtime failure, 2 for
usage and 3 for configuration failure. To roll back, stop the proxy, remove
the test client's explicit proxy setting and use the default offline build.

## Verification

```sh
cargo fmt --manifest-path proxy/Cargo.toml --all --check
cargo clippy --manifest-path proxy/Cargo.toml --all-targets --frozen -- -D warnings
cargo test --manifest-path proxy/Cargo.toml --frozen
python3 -B proxy/loopback.py proxy/target/debug/wayvex
```

Only the last command uses sockets. It requires Linux and Python 3.11+.
It creates its own IPv4 loopback endpoints and exercises the built CLI,
including deadline expiry in real time. Offline tests cover IPv6 syntax,
every head split, size limits, policy and the shared CLI goldens.

## Dependency record

Linux x86-64, Rust 1.100.1. [Cargo.toml](Cargo.toml) selects Tokio 1.55.0
for a current-thread executor, TCP, signals, cancellation and timers, and
httparse 1.10.1 for HTTP syntax. Wayvex applies the CONNECT restrictions
and owns the relay. No TLS, crypto or peer engine is linked by this slice.
The [lockfile](Cargo.lock) records crates.io sources and digests for all
18 external packages including platform alternatives. Archive SHA-256
values matched the lock. Use `cargo tree --manifest-path proxy/Cargo.toml --frozen -e features`
to review the resolved graph. Linux uses system libc. Build scripts include
httparse, libc, proc-macro2 and quote. Tokio macros run at compile time.

Keep Wayvex under MPL-2.0. All locked crates offer MIT. Retain their
copyright and permission notices, plus the Unicode-3.0 notice required by
unicode-ident. Include all applicable notices and MPL source information
before distribution. No artifact is approved for release.

Against the [RustSec snapshot](https://github.com/RustSec/advisory-db/tree/3efcfee55d810116c8a14adfd04077b56cf006b0)
on 2026-12-27, the matching non-withdrawn crate advisories for bytes,
mio, socket2 and Tokio all included the selected versions in patched ranges.
This comparison covers published records only. The proxy maintainer must
recheck advisories, checksums, features and notices on updates and before
release. Block affected builds, update the lock, rerun both workspaces and
the isolated suite, and obtain independent review before integration.
