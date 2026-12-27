# First Alpha · Basic TCP proxy

Proposal 1.0 · C3/R3 · reviewed source baseline
`96d2bbd14884bcabbfb1a0d05f7a079b0db9a375b3e8d04f3512bfa96456eea0`

The first Alpha connects a local client to a destination over TCP, directly
or through one configured proxy. This replaces the [earlier Alpha](deferred-reality.md).
Its A01–A04, S0 and S1 belong to future REALITY work. They remain unchanged
in substance and do not gate this profile. No TUN, UDP, BIND, interception,
MITM, VLESS, REALITY, peer engine, fallback or system routing changes.

The [Alpha.2 DNS proposal](alpha2-dns.md) describes a separate opt-in
extension. Existing configurations keep this contract.

## One connection

Proposed opt-in invocation on an isolated host with trusted local users

```text
wayvex serve proxy.conf
```

Example configuration for an owned HTTP origin listening on 18080

```text
proxy 1
listen mixed 127.0.0.1:1080
allow 127.0.0.1:18080
default direct
```

One UTF-8 file up to 64 KiB. Separate tokens with single ASCII spaces. Require the version and one listener first,
then 1–128 exact destination authorities, then one default. Accept LF or
CRLF and a final unterminated line. Reject duplicate or unknown fields,
extra tokens and invalid combinations before binding. No environment
proxy discovery. Bind numeric loopback only. Require decimal ports 1–65535,
bracket IPv6, normalize DNS names to lowercase ASCII LDH labels (1–63
bytes each, 253 total), reject ambiguous numeric hosts, zones, userinfo,
escapes in authorities and self-loops including mapped addresses.
Deny anything outside the list. Loopback alone does not authenticate a
local client. Use synthetic data and owned loopback targets for all tests.

Support a fixed default or `policy FILE` in its place. For policy,
load one bounded v1 snapshot before bind. Map `Target::parse` and
`Snapshot::explain` to one choice. Direct goes directly, Route requires
an exact candidate mapping, Reject and Unavailable stop. Denial or missing
mapping causes zero lookups and dials. Apply destination limits to every
choice. The offline library keeps no sockets, timers or secrets. Existing
commands, exit codes and golden output remain unchanged.

For upstream selection, insert named `outlet ID KIND IP:PORT` rows before
the default and reference ID by candidate or `default via ID`. Use one
explicit numeric loopback endpoint in the fixture. For mixed append exactly one member
`http`, `socks5` or `socks5h` to the row. Resolve this at validation.
No protocol probes, racing, retries or switching on failure. Never send a
credential to discover a protocol. Reject unresolved TLS settings, unknown
members, duplicate IDs and unsupported kinds before bind.

## Wire contracts

| Mode | Client to Wayvex | Wayvex to next hop |
| --- | --- | --- |
| Direct | No listener | Open the selected TCP destination once |
| HTTP | HTTP/1.1 absolute-form or CONNECT | Forward absolute-form for HTTP, CONNECT for tunnels |
| HTTPS | TLS to the listener, then HTTP/1.1 | Verify proxy TLS before HTTP or CONNECT |
| SOCKS5 | CONNECT with IP or domain | Resolve locally once and send an IP |
| SOCKS5h | Alias of SOCKS5 with identical wire behavior | Send domain unchanged in meaning, no local target lookup. Literals stay IPs |
| Mixed | Peek one byte under the setup deadline. 0x05 selects SOCKS5, an ASCII HTTP method initial selects HTTP. Preserve that byte. Reject anything else | Use only the configured member above |

TLS never shares the mixed listener. CONNECT carries opaque bytes, including
destination TLS. HTTPS here protects the proxy hop. No destination certificate
or key substitution. The inbound alias cannot recover a hostname a client
already resolved. For HTTP upstreams preserve the approved hostname for
remote resolution. For Direct and SOCKS5 pin the selected address for
the connection and enforce address policy after resolution. Start with
explicit local name-to-loopback mappings for fixtures. Reject unmapped local
names without ambient DNS in tests. Remote resolution requires trusting
the configured upstream to enforce the destination boundary. Reject remote
names when local IP enforcement is required. Never silently resolve locally.

### HTTP/1.1

Follow [RFC 9110 §§7, 9.3.6, 11](https://www.rfc-editor.org/rfc/rfc9110.html)
and [RFC 9112 §§2–7, 9, 11](https://www.rfc-editor.org/rfc/rfc9112.html).
Use a maintained parser plus explicit framing checks in both directions.
Cap each head at 16 KiB and 64 fields. Require CRLF, one matching Host,
no folding, control bytes, conflicting authorities or fragments. Require
explicit CONNECT port and no body. Allow absolute http URLs with default
port 80, preserve path/query, substitute / for empty path. Use origin-form
on direct and SOCKS paths. Reject absolute https URLs and Upgrade.
One forward exchange per connection. Emit Connection close. Never turn
forward HTTP into a raw relay or process a pipelined second request.

Start with GET, HEAD and fixed-length POST. Stream exact lengths. Reject
duplicate or malformed lengths, transfer coding on requests, Expect,
connection options naming framing or routing fields and ambiguous framing
before dial. Strip hop fields, Connection nominees and proxy credentials.
Regenerate Host. Preserve origin Authorization only on forwarded requests.
Validate responses before forwarding. Respect bodyless HEAD, 204 and 304.
Handle bounded chunked decoding, fixed length and permitted close-delimited
responses separately. Reject conflicting framing, invalid chunks, unexpected
101 and truncation. Close on late errors without writing a second response.

For CONNECT only a complete 2xx upstream head opens the tunnel. Ignore
response framing fields on successful CONNECT as required by §9.3.6.
Preserve all bytes after either head once. Withhold early payload and
client success until establishment. Reject non-2xx including 407, with
no credential replay. Use local 400/403/405/431 for malformed, forbidden,
unsupported and oversized requests, 502/504 for upstream failure/timeout.
Send 407 with a local challenge only when local authentication is enabled.

### SOCKS and authentication

Implement the CONNECT subset of [RFC 1928 §§3–6](https://www.rfc-editor.org/rfc/rfc1928.html).
Check version, offered method, reserved octet, command, ATYP, exact address
length and big-endian port. Consume the full upstream bound address even
when fragmented. Permit a zero bound port in responses. Success requires
REP 0. Preserve coalesced payload. Reject unsupported methods with FF,
denial with 02, BIND/UDP with 07 and unsupported address types with 08.
Do not echo untrusted responses. Test local versus remote DNS using the
[curl SOCKS5 hostname convention](https://curl.se/docs/manpage.html#--socks5-hostname).

The example selects the initial no-auth profile by omission on trusted
loopback only. Never expose this profile to untrusted local users.
Reject proxy credentials and unsupported auth configuration in that slice. For authenticated
hops, independently configure required methods and protected file references.
Never log headers, identifiers, addresses, payload, keys or raw errors.
Require TLS for HTTP Basic and never pass Proxy-Authorization across hops.
[RFC 1929](https://www.rfc-editor.org/rfc/rfc1929.html) credentials are cleartext.
Limit them to explicitly trusted loopback with ephemeral synthetic secrets
and reject missing or failed authentication without no-auth fallback.

### TLS and lifecycle

Use an unmodified maintained Rust TLS implementation with reviewed primitives.
Configure the listener certificate chain and matching private key explicitly.
For upstream require an independent expected DNS/IP SAN, explicit roots,
valid time, server purpose, verified signatures and chain. Additional pins
can only narrow trust. No permissive verifier, ambient roots, CN fallback,
early data or plaintext retry. TLS 1.3 and HTTP/1.1 only. Reject conflicting
ALPN. Follow [RFC 9846 §§4–6](https://www.rfc-editor.org/rfc/rfc9846.html),
[RFC 9525 §6](https://www.rfc-editor.org/rfc/rfc9525.html) and
[RFC 5280 §6](https://www.rfc-editor.org/rfc/rfc5280.html).
Keep TLS file grammar, dependency pins and negative fixtures together
in the TLS batch before enabling either HTTPS mode.

Limit to 32 sessions including handshakes. No application queue. Share a
five-second monotonic setup deadline from acceptance through dial and proxy
handshakes. Apply 30 seconds idle from activation or last positive payload
write. Slow input cannot extend setup. Use 16 KiB payload buffers per direction
and backpressure. No cumulative tunnel size cap. Propagate EOF after pending
writes, keep the other direction live, distinguish TLS truncation from clean
closure. On stop close admission, cancel pending work, drain active streams
for at most two seconds then abort and join all tasks. Verify disposal before
returning capacity. The offline lease model's 60-second run limit does not
apply to a long-running listener. Keep errors and counters bounded.

## Ordered acceptance

X marks a directly tested boundary. 0 marks no direct assertion.

| ID | Input | Policy/DNS | Upstream | TLS | Relay | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| BAP1 | X | X | 0 | 0 | X | HTTP forward and CONNECT, SOCKS5 and alias, mixed to Direct. Malformed and denied inputs make zero attempts. Existing CLI goldens pass |
| BAP2 | X | X | X | 0 | X | Capture synthetic next-hop requests in memory. Assert ATYP, Host, DNS counts, one selection, fragmented success, 407 and SOCKS failure with zero retry |
| BAP3 | X | 0 | X | X | X | HTTPS on both hops, valid synthetic CA, wrong SAN, unknown issuer, expiry, key mismatch, pin mismatch, wrong method and credential isolation |
| BAP4 | X | X | X | X | X | All 5 ingress × 6 egress choices, both mixed ingress paths and all mixed members, IPv4/IPv6, no external sockets or DNS |
| BAP5 | 0 | 0 | 0 | 0 | 0 | Independent build, audit, rollback and exact revision evidence for the tested program |

Land in that order after contract review. BAP1 starts with the smallest
working HTTP CONNECT → Direct loopback test and bounded relay, then adds
forwarding and SOCKS parsing. Each partial batch rejects unimplemented
settings. BAP2 adds typed upstream adapters. BAP3 adds TLS and hop auth.
Use separate opt-in loopback tests and independent clients alongside
offline byte fixtures. BAP4 must include simultaneous bidirectional streams
over 1 MiB, slow readers, every header split, early bytes, both half-closes,
truncation, stalled setup, 33rd session rejection, cancellation and immediate
port reuse after cleanup. Compare exact bytes in memory and count attempts,
resolver calls and outstanding tasks. No public peers or live credentials.

Wayvex owns protocol decisions, configuration, routing and relay in Rust.
Evaluate Tokio, httparse and rustls with a maintained cryptographic backend
only in the batches that need them. Pin reviewed versions and features,
record transitive and native inputs, licenses, notices, advisories and
maintenance ownership. Preserve MPL-2.0 and forbid unsafe product code.
Keep default checks offline with dependencies prefetched. No copied proxy
core. Require independent local and remote code/security review against the
exact candidate under [AGENTS](../../AGENTS.md).

For BAP5 follow [release checks](../releases.md), compare two clean builds
on the pinned platform, lockfile and artifact hashes, review version ordering
and document limitations. Stop the listener and revert to the previous
offline binary on failure. No tagging, signing, publication or deployment
without separate approval. All BAP observations remain pending in this draft.
