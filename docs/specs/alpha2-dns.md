# Alpha.2 · DNS for explicitly granted loopback targets

D1 proposal 1.0 · C3/R3 · [Alpha.1 baseline](alpha-runtime.md)
`331f67e8dfac62d8ac174bf5dc186e2232846a737663c2ac81052579ac653bf3`

An explicitly configured DNS fixture can select among preapproved TCP
destinations for one name and port. This proposal extends `wayvex serve`.
D1 changes documentation only. Implementation and acceptance are pending.

Keep all Alpha.1 behavior for existing files, including numeric-only HTTP
to Direct, static pins, delegated names, hop authentication and strict TLS.
Keep the root library and default CLI offline, including v1 policy, output,
exit codes and empty-registry builds. Only the proxy workspace may gain
dependencies. No query at startup or in `validate` or `explain`.

## Grants

Example for owned origins and a non-forwarding DNS fixture on one
isolated Linux host.

```text
proxy 1
listen mixed 127.0.0.1:1080
resolver 127.0.0.1:15353
allow origin.test:18080 dns A 127.0.0.2 127.0.0.3
allow other.test:18080 dns AAAA ::1
default direct
```

- Keep the [Alpha.1 grammar and limits](alpha-runtime.md#one-connection).
  Insert exactly one `resolver IP:PORT` immediately after the listener if
  and only if any `dns` grant exists. One numeric loopback endpoint serves
  UDP and TCP. Bracket IPv6 socket addresses. Resolver transport family
  is independent of the requested record type.
- Add `allow NAME:PORT dns TYPE IP [IP ...]` among the 1–128 grants.
  Require at least one label before `.test`, lowercase ASCII LDH normalization,
  exact port, and 1–8 distinct bare loopback IPs of the indicated family
  (`A` or `AAAA`). Reject duplicate authorities across all forms, including
  case variants and different query types. No wildcard, zone, mapped IPv6,
  numeric alias, trailing dot, port translation or implicit numeric grant.
- Reject malformed or incompatible settings before binding. The resolver
  must differ from the listener, every outlet and every granted socket
  endpoint. Check every possible IP with its granted port against the
  listener, resolver and all outlets, including unused members.
  Neither local clients nor DNS answers may choose a resolver.
- Use only trusted local users and owned fixtures with synthetic data.
  Loopback DNS is unauthenticated. Do not grant sensitive services or
  fixtures capable of forwarding outside the test. No open proxy, public
  resolver, system DNS, hosts file, search suffix, environment discovery,
  public traffic or deployment.

## One decision per request

Compile each permitted authority before bind to a `RoutePlan`. A
`Fixed(Route)` reuses the existing decision. A `Resolve(LocalGrant)`
stores one query type and an ordered set of approved IPs with their
concrete routes. Keep one immutable configuration snapshot per listener.

| Input and selected outlet | Behavior |
| --- | --- |
| Numeric destination or existing static pin | Existing rules, zero DNS. Never turn a pin into a delegated name |
| DNS grant to Direct | Permit the named target on all listeners, including HTTP forward and CONNECT. Connect once to the selected IP and granted port |
| DNS grant to SOCKS5 | Connect once to the numeric proxy. Send only the selected IP (ATYP 01 or 04) and original port in SOCKS CONNECT |
| Bare delegated name to HTTP, HTTPS or SOCKS5h | Preserve Alpha.1 fixed delegation and send the approved name. No local target query, including on upstream failure |
| Mixed outlet | Use the typed member fixed at startup. Only its SOCKS5 member accepts DNS grants |

A fixed default incompatible with a DNS grant is invalid. For `policy FILE`,
evaluate the normalized name and **every** configured IP on the same v1
snapshot. Require all Direct or all Route via the same mapped SOCKS5
candidate. A rejection, unavailable choice, missing mapping, conflicting
decision or delegated route denies the entire grant without lookup. Never
prune the list to turn a denied policy into success.

In the shared session path, finish listener TLS and required client
authentication, validate framing and Host, match the exact plan and check
output head limits before cache access or query. Inbound SOCKS5h remains
a SOCKS5 wire alias. For local HTTP forwarding, use origin-form and keep
the normalized requested authority in Host. Proxy TLS identity and SNI
never trigger target DNS. Send no credentials or payload to DNS.

On success, choose the first configured IP present in the validated answer.
Check membership against the same plan even on a cache hit. Pin its route
for the connection and use the existing single connector, handshake and
relay. Never try a second IP, family, protocol or outlet. Withhold tunnel
success and early data until establishment. Keep CONNECT opaque.

## DNS transaction

This narrow fixture profile follows [RFC 1035 §§4.1–4.2](https://www.rfc-editor.org/rfc/rfc1035#section-4),
[RFC 5452 §9](https://www.rfc-editor.org/rfc/rfc5452#section-9) and
[DNS over TCP framing](https://www.rfc-editor.org/rfc/rfc7766#section-8).

1. On a miss send one standard, nonrecursive query with a fresh unpredictable
   16-bit ID from an OS random source, one absolute IN question
   for the configured name and type, and no other sections. Fail closed
   on entropy failure. Bind a fresh same-family loopback ephemeral port
   and connect the UDP socket to the exact configured peer. Read at most
   513 bytes to detect and reject anything over 512.
2. Require the expected source address and port, matching ID, QR=1,
   standard QUERY opcode, clear reserved Z bit and exactly one matching
   question (case-insensitive full labels, type and class). An unrelated
   source cannot satisfy the connected socket. A malformed or mismatched
   response from the peer fails this lookup.
3. Only a validated UDP NOERROR response with TC=1 may trigger one TCP
   exchange at the same endpoint. Require a complete echoed question,
   zero other counts and no trailing bytes in this restricted truncation
   signal. Close UDP first. Send the same question with a fresh ID.
   Use a two-byte network-order size before each TCP message. Reject
   lengths outside 12–4096 before allocating, read exactly one complete
   frame, validate again and reject TC on TCP. Close the socket. No
   retransmission, timeout fallback, alternate server or transport race.
4. Accept a positive response only with TC clear, NOERROR, 1–8 answer
   records and empty authority and additional sections. Fully consume the
   DNS message. Require each owner to match the full question name, class IN,
   requested type and exact RDATA length (4 or 16). Reject duplicate IPs,
   malformed compression, aliases including CNAME and DNAME, unexpected
   records, trailing bytes or **any** IP outside the approved set. Never
   follow referrals or trust additional addresses.

Only DNS client traffic to this one fixture may use UDP. No UDP proxy,
DNS listener, recursion, EDNS, DNSSEC validation, DoH, DoT, general remote
resolution, TUN, interception, VLESS, REALITY or Vision.

## Time, cache and errors

Bound lookup including waiting, UDP and optional TCP by the earlier of
one second from lookup entry and the existing five-second absolute setup
deadline. Check both limits before DNS I/O and accepting or caching the
answer. Recheck the setup deadline before the proxy or origin dial. Keep 32
sessions including lookups, no separate work queue or detached tasks.
Drop lookup sockets and release waiters on cancellation. Retain the
30-second relay idle limit and two-second shutdown grace.

Keep at most one positive set per exact grant (snapshot, resolver, name,
port and type), at most 128 sets. Use monotonic receipt time plus the
smallest answer TTL capped at 60 seconds. Treat a TTL with the high bit
set as zero per [RFC 2181 §8](https://www.rfc-editor.org/rfc/rfc2181#section-8).
Zero permits this request only. At expiry discard before use. Never cache
failures, serve stale data, refresh in the background or retain across
restart. Coalesce concurrent misses per grant with a cancellation-safe
guard and recheck after waiting. Waiters keep their own deadlines. After
failure or zero TTL, a waiter needs its own answer. Never hold a global
lock across I/O or a lookup guard through the relay.

| Condition after valid client negotiation | HTTP | SOCKS REP | DNS / target or outlet |
| --- | --- | --- | --- |
| Missing grant or policy denial | 403 | 02 | Zero / zero |
| Unapproved answer IP | 403 | 02 | Lookup / zero |
| NXDOMAIN or NOERROR with no answers (NODATA) | 502 | 04 | Lookup / zero |
| SERVFAIL, other DNS errors, invalid reply or I/O failure | 502 | 01 | Lookup / zero |
| DNS deadline reached while setup time remains | 504 | 04 | Lookup or wait / zero |

Distinguish NXDOMAIN, NODATA, SERVFAIL and timeout internally even when
wire errors coincide. Require the same matching question, TC clear and
all three record counts zero for a negative response. Reject trailing
bytes. Treat other negative shapes as invalid replies. Retain Alpha.1
malformed request, authentication and overall setup timeout behavior.
Never log raw names, addresses, packets, credentials or peer errors.

## Ordered acceptance

| ID | Scope and evidence required before advancing |
| --- | --- |
| D1 | Review this contract, compatibility, limits, failure cases and matrix. Documentation only |
| D2 | Review locked dependencies. Test pure message handling offline and isolated UDP/TCP transport separately. Keep new settings rejected until wired |
| D3 | Implement grants, admission, resolution and cache in the shared proxy. Prove endpoint choice, origin Host, SOCKS ATYP and zero unauthorized attempts |
| D4 | Run the full old and new matrices, adversarial fixtures and resource checks below on the integrated program |
| D5 | Review version, notices, frozen builds and release evidence. Repeat on the actual merged revision |

For D2 prefer [domain 0.13.1](https://docs.rs/domain/0.13.1/domain/)
(BSD-3-Clause) with minimal wire features and existing Tokio transport.
Review [RUSTSEC-2026-0310](https://rustsec.org/advisories/RUSTSEC-2026-0310.html)
and current advisories. Evaluate hickory-proto only if needed. Require
bounded maintained parsing and encoding, including compression. No custom
wire parser, crypto or implicit resolver stack. Before activation verify
actual features, MSRV, archive hashes, transitive and native inputs,
licenses, notices and maintenance under the [dependency process](../../proxy/DEPENDENCIES.md).
No dependency is approved by this proposal.

**Offline.** Exercise invalid configuration, name and IP policy disagreement,
wire bounds, pointer loops, counts, lengths, wrong flags, ID, question,
owner and type, mixed allowed/denied answers, reordered addresses and all
failure classes. Use a controlled clock for expiry, zero, minimum, high-bit
and capped TTLs. Keep ordinary frozen tests free of network I/O.

**Owned loopback.** Keep the [unchanged Alpha.1 matrix](../../proxy/ACCEPTANCE.md)
with 660 successes, 234 denials and zero DNS. Use separate independent
fixtures for the new matrix. Cross each A and AAAA target with Direct,
SOCKS5 and mixed-selected SOCKS5. Include unauthenticated and all compatible
authenticated profiles independently on each hop.

| Per target family | Ingress profiles | Outlet profiles | Configurations | Exchanges per round |
| --- | ---: | ---: | ---: | ---: |
| HTTP, HTTPS, mixed HTTP | 1 + 2 + 1 | 1 + 2 + 2 | 20 | 40 (POST and CONNECT) |
| SOCKS5, SOCKS5h, mixed SOCKS | 2 + 2 + 1 | 1 + 2 + 2 | 25 | 25 (CONNECT) |

Across 90 configurations deny one ungranted name each before lookup.
With one fresh grant and a 60-second TTL per configuration, require 130
successful exchanges in the first round (90 UDP queries) and 130 more
within TTL (zero new queries). Count one exact next-hop TCP connection
per success. Compare independent client, DNS, upstream and origin bytes
and socket metadata. Keep DNS attempts distinct from proxy dials.

Separately test both resolver families, wrong source and 512/513-byte
UDP. Assert exactly one same-peer TCP query on valid truncation and none
on malformed TC or timeout. Split TCP prefixes and bodies. Reject short
and oversized frames. Test cache isolation, expiry with changed answers,
concurrent misses, cancellation, stalls and late replies. Verify zero
queries for invalid client authentication, denied policy, literals, static
pins and delegated names. Check no premature success, duplicate dial,
ambient resolver call or task leak. Include 33rd-session rejection and
immediate port reuse on stop.

Follow [AGENTS](../../AGENTS.md) for independent local and remote code
and security review. For D5 follow the [release checklist](../releases.md)
for the proposed `0.2.0-alpha.2` Linux x86-64 GNU candidate. Recheck the
actual lock and notice inventory, compare two clean builds and rerun
acceptance on the extracted binary. Roll back by stopping the listener and
restoring the previous reviewed binary and matching configuration. No
cross-platform or production claim. Release actions need separate approval.
