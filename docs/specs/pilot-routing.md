# Named destinations and a remote proxy

Revision 1.1 · C2 / R3 · follows the [TCP pilot](network-pilot.md)

## Scope

After independent review and merge of this contract, implement these
stages in order. Validate an exact name through a local resolver, then
allow one authenticated HTTPS upstream. Add a dedicated SOCKS5 TCP
listener and test everyday clients. Submit each feature independently.
Prove each step on owned loopback with ephemeral credentials before
merging. Keep the behavior of `proxy 1` and `pilot 1`, the offline
workspace, CI and public archives unchanged.

P1–P5 apply except for the explicit additions below. These changes do not
permit new public checks, changes to system networking or production use.
The S1–S3 [public check](public-check.md) stays on its original numeric
loopback grant in a managed environment. It cannot qualify the new paths. Only
the operator can approve a separate live trial under P5. Record DNS,
listener and upstream controls alongside the original evidence.
If the route, peer, file tree or resolver cannot be trusted, hold the trial.

The later [daily client contract](daily-client.md) defines the only
exception to R2 and T2 numeric forwarding, with an explicit `pilot 4`
gateway and site list. It does not change D, R, T or U behavior or
authorize testing other public targets.

## D1–D4 · resolve one name

**D1 · explicit file.** Use `pilot 2` in the separate feature build only.
Use the existing HTTPS listener, an exact IPv4 origin grant, one new
line and the required v1 policy, in that order.

```text
pilot 2
listen https LOOPBACK:PORT KEY CERT auth basic CLIENT_FILE
origin SCOPE IPV4:PORT
dns NAME LOOPBACK:PORT
policy POLICY_FILE
```

Use a numeric loopback resolver distinct from the listener and origin.
The operator controls the local resolver and its configuration. Exercise
an owned non-forwarding fixture in tests. A live resolver needs separate
review of name disclosure and all forwarding paths. No implicit lookup,
search list, system resolver or user-controlled resolver selection.

**D2 · name and policy.** Accept exactly one ASCII DNS name, matching
labels case-insensitively, with at least two labels. Enforce v1 host syntax
and reject trailing dots and numeric aliases. Exclude localhost, local,
home.arpa, in-addr.arpa and ip6.arpa including subdomains. Use `.test`
names for synthetic network fixtures. Ordinary HTTP authority handling
stays unchanged. Require the same exact name and port
in the authenticated CONNECT authority and Host. The name grants no
permission to request the numeric address directly.

Require v1 Direct decisions for both the name and the independently
configured IPv4 address. A valid denial still loads, retains the grant for
reload checks and cannot consult even a warm cache. The address is an
independent constraint, so an arbitrary CDN or a changed record can fail.
Require the client to verify the origin's DNS identity inside the tunnel.

**D3 · validate before dialing.** Reuse the bounded A query, connected
UDP, validated truncation fallback to the same resolver over TCP, response
checks and single-flight cache from [Alpha.2](alpha2-dns.md). Request
recursion (RD=1) only for explicit pilot DNS over both UDP and TCP.
Keep ordinary queries unchanged. Require a single A response, with no
authority or additional records. A zero or high-bit TTL is usable once.
This deliberately excludes many public domains. Use the shared one-second
DNS budget within setup. Reject an alias, extra address, mixed answer,
mismatched question, malformed reply, empty answer, expiry or timeout.
Every accepted answer must match the one approved IPv4 address. Respect
the received TTL with a 60-second cap. Never cache failures, zero TTL or
high-bit TTL. Do not use a stale entry after a failed refresh. Recheck
the selected route at the final dial. No alternate IP, bypass or retry.

**D4 · prove isolation.** Check and inspect load the same plan without
opening sockets. Report only a static decision and DNS state. Trace zero
queries and zero dials for pre-lookup denial. Trace exactly one target dial
on success, zero on invalid answers, cache reuse before expiry and fresh
validation after reload. Count resolver TCP separately from origin dials.
Exercise simultaneous misses, changed answers after expiry, stale replies
after cancellation and a compressed reply. Check non-test host syntax
offline without looking it up. Reject changes to the name, resolver, mode or
origin during reload, even with empty route tables. Successful replacement
must cancel outstanding work and drop cached data before acknowledgement.

## R1–R4 · one authenticated upstream

**R1 · explicit file.** Use `pilot 3` with the same listener and origin,
an optional D1 DNS row, exactly one upstream row and a mandatory v1 policy.
The upstream row uses a fixed candidate ID `gateway` and the existing
[TLS material format](../../proxy/README.md#https-listener-and-outlet).

```text
upstream https IPV4:PORT IDENTITY pin=LEAF ROOT auth basic UPSTREAM_FILE
```

Use the same scope and port rules as the origin. Require distinct
endpoints for all roles, TLS 1.3, HTTP/1.1 ALPN, verified service identity,
one explicit trust root and one leaf pin. IDENTITY is the expected
certificate DNS name or IP, never looked up. Require a distinct upstream
Basic pair. Reject identical credential contents after parsing, including
an optional final newline and any credential rotation.
Keep secrets in protected files. Never send the client's authentication
header, send credentials before verified TLS, downgrade or use a second hop.

**R2 · one route.** Require the v1 Route decision to select `gateway` for
the origin IP and, if configured, the name. Other decisions, including
Direct, deny access. Check this before DNS. Tie the single selected
transport to the approved HTTPS profile even for a DNS-dependent route.
Recheck the upstream address before and after connecting. Send a fresh
numeric CONNECT and matching Host for the approved origin, never delegate
the name. Only a valid HTTP/1.1 2xx CONNECT response admits tunnel data. No retry
on 407, refusal, bad certificate, timeout or unexpected response.

**R3 · final enforcement.** The socket peer proves only which proxy
was reached. An upstream may ignore the requested authority. Use an
owned proxy with independent enforcement of the exact final origin,
verified routing and a separate deny-by-default firewall on each host.
Permit the first proxy to reach only the upstream and the local resolver
when selected. Permit the upstream to reach only the approved origin.
Keep end-to-end origin TLS verification in the client. Compare the client,
both proxies and origin observations. A simulated upstream cannot qualify
a real VPS.

**R4 · regression and revocation.** Test numeric and DNS modes, binding
of the TLS profile, credential separation, pre-dial denials, handshake
and CONNECT failures, no fallback, shutdown and credential rotation.
Test a DNS-selected route with bad pin or ALPN and zero credentials sent.
A 407 or interrupted success head must release no early client bytes.
Reject in-place changes of the upstream endpoint, TLS identity, pin or
trust root, including changed certificate bytes under the same filename.
Use a controlled restart for trust changes. Rejected reloads retain old
access. Preserve P4 shutoff and P5 recovery on both machines.

## T1–T3 · authenticated SOCKS5 TCP

**T1 · local listener.** In the new formats only, permit a dedicated
`listen socks5 LOOPBACK:PORT auth rfc1929 CLIENT_FILE` instead of the
HTTPS listener line. For a numeric-only SOCKS5 client with Direct
routing, omit the DNS row in `pilot 2`. Require an authenticated client
on a private, single-user machine. Never publish this port. RFC 1929
credentials are cleartext even on loopback. Use a fresh random pair with
no other use and keep it distinct by value from upstream credentials.
Stop clients before releasing the listener port. SOCKS5 does not
authenticate the server. Do not accept an unauthenticated
method or a mixed listener. When offered both methods, select only
username/password. Stop on failed authentication. The client must still
verify the origin over TLS independently.

**T2 · same authorization.** Reuse the TCP CONNECT parser and the exact
D/R grant and policy checks. Deny BIND and UDP ASSOCIATE before DNS and
dial. When a name is configured the client must pass that name (for curl,
use `socks5h`). A locally resolved IP grants no equivalent permission.
Only the numeric pinned destination can reach the HTTPS upstream. Keep
the same limits, counters and reload semantics. Never switch the listener
protocol or disable authentication on reload.

**T3 · evidence.** Test fragmented and coalesced authentication and
request bytes, wrong credentials, refused methods, rejected names and
ports, DNS failures, direct and HTTPS routes, quota recovery, credential
rotation and revocation. Check the expected SOCKS status and real dial
counts. Require zero proxy credentials at the origin. Stop, remove client
settings and discard test credentials on rollback. Never send plaintext
SOCKS passwords to a public upstream.

## U1–U3 · everyday client acceptance

1. **U1** Use ordinary curl and Git clients against isolated, owned HTTPS
   fixtures with both listeners and both direct and remote paths. Verify
   TLS on every HTTPS hop, including the origin. Only the local SOCKS5
   hop uses plaintext. Use command-scoped proxy settings, no redirects
   or bypass, no accounts and no persistent changes to client settings.
   Verify a file digest and the exact ref and object ID returned by
   `git ls-remote --exit-code` from a synthetic Git repository. Exercise
   both clients on all four named paths including SOCKS5h. Include numeric
   connectivity as a control. Use a fresh HOME outside any repository.
   Disable ambient configuration, credential helpers, URL rewriting,
   tracing and proxy exclusions. Keep credentials out of command arguments,
   process environments and diagnostics. Pass them through stdin or
   protected files.
2. **U2** Confirm refusal after acknowledged policy revocation and absence
   of direct fallback. Test an unavailable proxy and recovery. Check exit
   statuses, source and destination observations and connection attempts
   from clients and their helpers. Restrict TCP to the listener and require
   no client DNS traffic. Keep P4 and D4 cancellation checks in the suite.
   Do not log sensitive arguments, credentials, request contents or real
   service addresses.
3. **U3** Document prerequisites, diagnostics and recovery. Include working
   examples for each listener and a protected client configuration.
   Revert to the previous executable and matching files only if all
   revocations remain enforced. A passing tool suite does not count as
   human testing, browser support, arbitrary Internet access or a
   supported release.

## Dependencies and review

| Requirement | Explicit grammar | Policy | DNS check | TLS upstream | Lifetime and reload | Client tests |
| --- | --- | --- | --- | --- | --- | --- |
| D1–D2 exact permission | X | X | 0 | 0 | 0 | 0 |
| D3–D4 verified address | X | X | X | 0 | X | 0 |
| R1–R3 remote exit | X | X | X | X | 0 | 0 |
| R4 revocation | X | 0 | X | X | X | 0 |
| T1–T3 SOCKS5 CONNECT | X | X | X | X | X | 0 |
| U1–U3 workflow | 0 | X | X | X | X | X |

Compile an immutable grant before creating per-generation cache and
transport state. Check the selected route against it after resolution.
This keeps DNS data from choosing a transport or weakening TLS.
New protocols, TUN, dependencies and publication remain outside this scope.
