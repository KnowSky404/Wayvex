# BAP4 · isolated TCP proxy acceptance

This is the executable acceptance plan for the [first Alpha contract,
revision 1.0](../docs/specs/alpha-runtime.md#ordered-acceptance). It covers
the CLI in this workspace on Linux x86-64 GNU. Use only an isolated,
trusted machine with IPv4 and IPv6 loopback. No real accounts, DNS
servers, system proxy settings or public targets are needed.

## Reproduce

Use the [pinned toolchain and native inputs](DEPENDENCIES.md), the
locked proxy cache, Python 3.11+ with cryptography and TLS 1.3, curl
with HTTPS proxy and SOCKS support, GNU nm, sha256sum and a Linux environment
supporting procfs, pidfds and strace of owned children. The checked
environment uses strace 6.13 with `--kill-on-exit`. Run from the root.
Before building, run this check from the same trusted environment.
It reports missing Python modules and tool features together, without
starting Wayvex or opening sockets. Stop on any error. A pass still
requires the tests below to verify both loopback families, SOCKS,
kernel pidfds and permission to trace owned children.

```sh
python3 -B proxy/check_prerequisites.py
```

1. Run the [offline root checks](../README.md#build-and-verify) in a
   subshell. After selecting the pinned toolchain, set
   `export CARGO_TARGET_DIR="$PWD/target"` and use a separate empty Cargo
   home there. Return to the original shell with its prefetched proxy cache
   before the next step.
2. Run [proxy verification](README.md#verification) through the frozen
   build. Keep the same trusted checkout and binary throughout the run.
3. Only on isolated, owned loopback, run both blocks from the root.
   Expect eight ignored Rust tests to run, including five DNS transport
   cases, two session tests and one shutdown-during-load test. Require
   all seven Python suites to pass. Allow several minutes for real-time
   deadline checks. Stop on a failure or a count mismatch.

```sh
set -eu
cargo test --manifest-path proxy/Cargo.toml --target-dir proxy/target --frozen --bin wayvex -- --ignored --test-threads=1
```

```sh
set -eu
binary=proxy/target/debug/wayvex
before=$(sha256sum -- "$binary")
printf '%s\n' "$before"
for suite in loopback reload_loopback https_loopback auth_loopback dns_loopback dns_matrix matrix
do
  python3 -B "proxy/$suite.py" "$binary" -f
done
after=$(sha256sum -- "$binary")
test "$before" = "$after"
```

For the verified extracted candidate, repeat the second block with
`binary` set to its absolute proxy path. Record each digest separately.
The comparison detects a changed file at the end of a run. It assumes
a private directory with no concurrent writers.

Record the actual base, head, merge preview, tree, tool versions and
results in the review handoff. A passing run describes that exact build.
Independent review, candidate reproducibility and release approval are
separate gates.

## Matrix counts

The table gives successful exchanges **per address family**, including
independent authentication variants. The five listener modes and six
outlet modes expand to six rows and eight columns. The mixed listener
peeks once. A mixed outlet has a single configured member for the run.

| Listener / outlet | Direct | HTTP | HTTPS | SOCKS5 | SOCKS5h | Mixed HTTP | Mixed SOCKS5 | Mixed SOCKS5h | Total |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| HTTP | 2 | 4 | 8 | 8 | 8 | 4 | 8 | 8 | 50 |
| HTTPS | 4 | 8 | 16 | 16 | 16 | 8 | 16 | 16 | 100 |
| SOCKS5 | 4 | 4 | 8 | 8 | 8 | 4 | 8 | 8 | 52 |
| SOCKS5h | 4 | 4 | 8 | 8 | 8 | 4 | 8 | 8 | 52 |
| Mixed HTTP | 2 | 4 | 8 | 8 | 8 | 4 | 8 | 8 | 50 |
| Mixed SOCKS | 2 | 2 | 4 | 4 | 4 | 2 | 4 | 4 | 26 |

Each family exercises 48 paths, 117 configurations, 330 successful
exchanges and 117 rejected requests. Both families together require
660 successful exchanges and 234 denials. The following rules determine
the counts.

- Include no-auth on every path. Add Basic on HTTPS and RFC 1929 on
  dedicated SOCKS listeners and explicitly selected SOCKS outlets.
  Cross all supported profiles independently, using different temporary
  synthetic values on the two hops. Mixed listeners always use no-auth.
- HTTP branches run a fixed-length binary POST and a CONNECT with opaque
  early bytes. SOCKS branches run CONNECT. SOCKS5h is an inbound alias
  with the same wire protocol. Clients can send an IP or a domain to either.
- Exercise numeric literals and an approved `.test` name. Direct for
  HTTP branches permits only numeric addresses, so reject the name there.
  For other paths reject a separate unknown name. Validate local pins
  for SOCKS ingress to Direct and for all SOCKS5 outlets. Check that
  delegated HTTP, HTTPS and SOCKS5h requests preserve the name and port.
  IP literals remain IPs.

## Evidence boundaries

- **Wire and delivery.** [matrix.py](matrix.py) drives the real CLI from
  independent Python sockets and OpenSSL. For Direct it accepts the
  connection on the owned origin. For an outlet it validates the exact
  next-hop handshake, opens a separate connection to the fixed owned origin
  and exchanges the actual payload in both directions. No address received
  from a peer controls a fixture dial. Check exact headers, hop credentials,
  bound addresses, binary bytes and EOF. Withhold the final handshake
  octet and check for premature status or payload. Reject extra bytes.
- **Attempts and DNS.** Trace only socket metadata for the test child.
  Every configuration checks the denial before any connect and exactly
  one expected TCP dial per success. Match family, address, port and
  accepted-client count. Check all listeners for leftover connections.
  Count two additional live socket descriptors and return to the
  pre-request baseline after each success. An extra resolver socket, probe,
  retry or alternate dial fails the test. The dynamic Linux build check
  also rejects imports of common libc resolver functions. These checks
  cover socket activity and imports. They do not instrument libc internals.
- **Framing and flow control.** Rust tests split representative CONNECT,
  POST, response and chunk fixtures at every byte boundary. A blocked
  one-byte sink verifies the 16 KiB read-ahead limit. The plaintext and
  TLS suites include simultaneous 8 MiB transfers in both directions,
  delayed readers, half-closes, fragmented setup, coalesced bytes and
  truncation. Test TLS truncation with a TCP reset on the opposite
  plaintext hop in both directions.
- **Lifecycle.** The opt-in Tokio test measures live tasks in the same
  listener loop as the CLI. Check 32 sessions including pending setup,
  refusal of the 33rd, cancellation, drain of one active relay, zero
  tasks after forced shutdown and immediate rebind. CLI tests cover
  the five-second shared setup and two-second shutdown deadlines.
  The matrix checks 30-second idle expiry after a successful reverse
  write and continued traffic and admission beyond 60 seconds.
- **Negative paths.** The matrix rejects invalid policy before bind and
  counts zero dials for a bad credential and a policy rejection.
  [loopback.py](loopback.py), [https_loopback.py](https_loopback.py)
  and [auth_loopback.py](auth_loopback.py) retain the curl client checks,
  malformed and denied inputs, unsupported methods, challenge isolation,
  no fallback, CA, SAN, expiry, key, pin, ALPN and truncation failures.
  Upstream certificate failures require one TCP connection for TLS and
  zero proxy application bytes.

On failure stop the test processes, discard the temporary credentials,
keep the candidate blocked and reproduce the failing case on the same
revision. Restore the last reviewed binary and matching configuration
together. Never remove a required authentication method to roll back.

## D4 · explicitly granted DNS

Keep the BAP4 checks above unchanged. The separate [DNS contract](../docs/specs/alpha2-dns.md#ordered-acceptance)
also needs the five opt-in Rust DNS tests, [D3 CLI cases](dns_loopback.py),
the DNS session test and the [D4 matrix](dns_matrix.py). Use only an
isolated Linux host with owned, non-forwarding UDP and TCP loopback peers.
The [reproduction steps](#reproduce) include all these checks.

Each configuration starts a fresh process with a single grant. Pair A
with an IPv6 DNS peer and AAAA with an IPv4 peer. Cross the six ingress
wire paths with Direct, SOCKS5 and mixed-selected SOCKS5. Only HTTPS
permits optional Basic and only dedicated SOCKS listeners and the two
SOCKS5 outlet choices permit optional RFC 1929. Vary the hops independently.

| Across both target families | Configurations | First exchanges | Repeat exchanges |
| --- | ---: | ---: | ---: |
| HTTP, HTTPS, mixed HTTP | 40 | 80 | 80 |
| SOCKS5, SOCKS5h, mixed SOCKS | 50 | 50 | 50 |
| Total | 90 | 130 | 130 |

Require a denial for an unknown name before any connect in every process.
In each round HTTP uses POST and CONNECT, while SOCKS uses CONNECT. With a
60-second TTL only the first exchange per process misses. Require 90 UDP
queries in round one, zero additional queries in round two and zero DNS
TCP connections. The fixture checks the complete question apart from
the random ID and echoes that ID. Expect 2,610 question bytes and 4,590
answer bytes across both families.

Count 350 accepted clients and 260 next-hop TCP dials in the child trace.
Direct accounts for 52 dials and the two SOCKS5 choices for 104 each.
Check the selected numeric endpoint, SOCKS address and original HTTP Host.
The scripted SOCKS peer connects only to its fixed owned origin. Require
80 POSTs, 80 HTTP tunnels and 100 SOCKS tunnels with 772 payload bytes
per exchange in each direction, totaling 200,720 bytes each way. Verify
byte equality, withheld handshake completion, EOF, half-close and return
to the process socket baseline. No credentials or payload enter the trace.

Run boundary cases separately from those totals. Check spoofed and
malformed replies, one same-peer TCP exchange for valid truncation, short
frames, stalls, late data, expired and zero TTLs, rebinding, different
ports, coalescing and no retry after refusal. Confirm that lookup shares
the five-second setup budget, idle expires after 30 seconds, pending
queries cancel during shutdown and active relays drain for two seconds.
The Rust session test holds 32 requests on one grant, checks the 33rd
rejection and counts zero live tasks after stop. Require immediate port
reuse. Keep the original matrix's zero-DNS assertions for legacy routes.

## Alpha.4 replacement and counters

Confirm the Rust shutdown-during-load test and all
[replacement cases](reload_loopback.py) passed in the [run above](#reproduce).
Repeat the Python suites with the extracted candidate.
See the [contract](../docs/specs/alpha4-runtime.md).

## Beta.1 controlled trials

Run the [opt-in load and recovery procedure](../docs/beta1-baseline.md)
separately from other suites. Treat the [first-use protocol](../docs/beta1-first-use.md)
as a separate consent-based activity. Automated runs never count as human trials.
