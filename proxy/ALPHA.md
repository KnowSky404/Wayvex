# Wayvex 0.2.0-alpha.4 · unsigned preview

Use only on an isolated, trusted Linux x86-64 GNU host. The Debian 13
reference host uses glibc 2.41, libgcc_s and the system dynamic loader.
Builds with the same version can require different glibc symbols. Check
the tested platforms for the exact archive digest before running either binary.
No installer, public service, Windows, macOS or mobile support is claimed.
This preview is unsigned.

## Check and run

Download the archive and `SHA256SUMS` from the [Alpha.4 release](https://github.com/KnowSky404/Wayvex/releases/tag/v0.2.0-alpha.4)
into an empty private directory. The public build comes from
[`f1866a0`](https://github.com/KnowSky404/Wayvex/commit/f1866a029e408652a881acf0bcd3f9521b8311cc3d49eb998b87a7315bd236c4).
The proxy requires GLIBC_2.38 and the offline CLI requires GLIBC_2.34.
Other builds can have the same filename and version. The public archive
is 2,491,916 bytes.

```text
f942398cb3fdd1076e5b96cdad72aef75fde4e3832f893005c882ff461867cb3  wayvex-0.2.0-alpha.4-x86_64-unknown-linux-gnu.tar.gz
```

Obtain the expected archive SHA-256 through a trusted review handoff.
Compare it with the local archive and run `sha256sum --check --strict SHA256SUMS` before extraction. Stop on mismatch.
An unsigned archive and its own checksum cannot authenticate a publisher.
Unpack the verified archive into a fresh private directory. From the
extracted top level run the following commands. Require all checksums
to pass and both versions to read `0.2.0-alpha.4`. Stop on any mismatch.

```sh
sha256sum --check --strict --quiet SHA256SUMS &&
  ./offline/wayvex --version &&
  ./wayvex --version
```

Both binaries support offline validate and explain with unchanged v1
policy semantics and exit codes. The help text remains the offline CLI
contract. The default source build produces the offline binary. Only the
opt-in binary at the archive root adds `check FILE`, `inspect FILE` and `serve FILE`.

For a minimal test choose unused loopback ports 1080 and 18080. If either
is busy, choose a free port and update every occurrence below. Leave
the existing process alone.

In a separate terminal use Python 3.11+ to serve a fresh directory
containing only a synthetic text file. Select HTTP/1.1 explicitly.
The proxy rejects the default HTTP/1.0 response.

```sh
scratch=$(mktemp -d) &&
printf 'Wayvex loopback OK\n' > "$scratch/check.txt" &&
python3 -I -B -u -m http.server 18080 --protocol HTTP/1.1 --bind 127.0.0.1 --directory "$scratch"
```

Save the following as `proxy.conf` beside the archive binary.

```text
proxy 1
listen mixed 127.0.0.1:1080
allow 127.0.0.1:18080
default direct
```

Run `./wayvex check proxy.conf` and `./wayvex inspect proxy.conf`.
Expect two direct decisions, one for HTTP and one for SOCKS5. Numbers
refer to grant and outlet declaration order. The commands use trusted
files without dialing. An invalid file returns 3. A valid policy can still
deny a destination. Runtime outcomes remain unknown until connection.

Start `./wayvex serve proxy.conf`. After `proxy ready`, try both branches
from another terminal with curl. Keep the per-command proxy options
even on loopback. Both requests must print `Wayvex loopback OK` and
`HTTP 200`. Confirm the server received two requests.

```sh
curl -q -sS --max-time 5 --noproxy '' -w 'HTTP %{http_code}\n' --proxy http://127.0.0.1:1080 http://127.0.0.1:18080/check.txt
curl -q -sS --max-time 5 --noproxy '' -w 'HTTP %{http_code}\n' --proxy socks5h://127.0.0.1:1080 http://127.0.0.1:18080/check.txt
```

## Verify a denial

Keep both processes running. Send the unlisted synthetic name through
the same HTTP proxy. Expect only `HTTP 403` and no new server request.

```sh
curl -q -sS --max-time 5 --noproxy '' -w 'HTTP %{http_code}\n' --proxy http://127.0.0.1:1080 http://unlisted.test:18080/check.txt
```

The two `direct` decisions in `inspect` apply only to the numeric grant.
The same port with a different host has no grant. Wayvex refuses the
request without resolving the name. Stop both processes if any result
is unexpected.

## Local control

After startup, SIGHUP requests a reload from the same path. Success closes
all old sessions and clears caches. On rejection old permissions remain
active. SIGUSR1 prints aggregate counters. See PROXY.md for safe file
rotation, acknowledgement and recovery. Disable signals before downgrading.

## Boundaries

- Only explicitly allowed, owned loopback endpoints are in scope. Keep
  all local users trusted. The example has no authentication. Never
  grant a sensitive service or a fixture that can forward elsewhere.
- Listeners accept HTTP, HTTPS, SOCKS5, the SOCKS5h wire alias or mixed
  plaintext HTTP and SOCKS. Choose Direct or one named HTTP, HTTPS,
  SOCKS5 or SOCKS5h outlet. Mixed outlets explicitly fix one plaintext
  member. No probes, failover, ambient DNS or system routing changes.
- HTTP/1.1 supports one GET, HEAD or fixed-length POST, or an opaque
  CONNECT tunnel. HTTP to Direct requires numeric destinations unless
  an exact DNS grant applies. Static pins and explicitly delegated names
  use no local DNS. Delegate only to an owned, non-forwarding fixture.
- Local DNS is off by default. For an exact `.test` name and port, Direct
  or SOCKS5 (including mixed fixed to SOCKS5) can use a single owned,
  non-forwarding numeric loopback resolver. Configure one A or AAAA
  grant with 1–8 approved loopback addresses. Every answer must be
  allowed. See PROXY.md for the configuration and policy rules.
  DNS is unauthenticated. A valid truncated UDP reply allows one TCP
  query to the same peer. Positive caching lasts at most 60 seconds.
  No general Internet forwarding, interception, TUN, UDP proxying, BIND,
  VLESS or REALITY.
- HTTPS secures the proxy hop with TLS 1.3. Configure certificate, key,
  explicit roots and peer name or IP as appropriate. No destination TLS
  termination. Use Basic only on HTTPS. SOCKS passwords cross the trusted
  loopback hop in cleartext. Use temporary synthetic values only. Private
  files require Linux procfs, process ownership, a single link and mode
  0400 or 0600. Never place credentials in arguments or the configuration.
- See the included PROXY.md for the exact grammar and limits. Repository
  links and source test commands there refer to the full checkout.
  BUILD.json identifies the source tree, version, target and binary
  digests. REGISTRY.json inventories locked crates and build membership.

## Recovery and source

Stop both test processes with Ctrl-C to clear the proxy cache. Stop any
separate DNS fixture, remove explicit client proxy settings and discard
temporary credentials. Disable reload and statistics signals before restarting
an older version. If the old configuration would restore revoked access,
keep the proxy stopped. Otherwise restore both retained Alpha.2
executables and their matching files. Use Alpha.3 only if upgrading from
that private candidate. Alpha.2 lacks `check` and `inspect`. Verify the
older package and both version strings against its own trusted handoff.
Restart the synthetic server and use the older proxy with its saved
mixed-listener example.
Repeat the two HTTP 200 checks and the HTTP 403 check before resuming.

Use `./offline/wayvex` for offline-only work.
Keep a listener stopped when required authentication
is unavailable. No service installation or host configuration is needed.

## Rebuild from the archive

The archive includes Wayvex source for both release binaries under
`source/`, licensed under Mozilla Public License 2.0. See LICENSE for
terms, including the source availability and modification requirements.
The included source is the release module set from Cargo dep-info. Use
the full reviewed Git tree for development and tests. Third-party terms
and acknowledgments are in notices/ and DEPENDENCIES.md.

Install Rust 1.100.1 and the native prerequisites. Prepare the locked
Cargo cache separately. The archive contains no registry cache. Both
programs are named `wayvex`. A shared Cargo target directory lets the
second build replace the first. From the extracted top level, use a
private executable temporary filesystem and separate outputs. If you
set `TMPDIR`, use an absolute path. Run both blocks in the same shell.

```sh
set -eu
out=$(mktemp -d)
(
  cd source
  cargo build --release --frozen --target-dir "$out/offline"
  cargo build --release --frozen --manifest-path proxy/Cargo.toml --target-dir "$out/proxy"
)
offline="$out/offline/release/wayvex"
proxy="$out/proxy/release/wayvex"
printf '%s\n' "$offline" "$proxy"
```

Both programs report the same version and help. To confirm their roles,
use the synthetic `proxy.conf` above. The offline program should print
a usage error and exit 2. The proxy should validate the file without
opening a listener. These checks do not start the test server.

```sh
test "$("$offline" --version)" = 0.2.0-alpha.4
test "$("$proxy" --version)" = 0.2.0-alpha.4
status=0
"$offline" check proxy.conf || status=$?
test "$status" = 2
"$proxy" check proxy.conf
```
