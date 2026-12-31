# TCP proxy listeners and outlets

This build covers [plaintext, TLS and hop authentication through BAP3](../docs/specs/alpha-runtime.md#ordered-acceptance).
Use only on a trusted, isolated host with synthetic data. When authentication
is omitted, any local process able to reach the listener can access the
allowed ports.
Do not allow a sensitive service or an endpoint that can forward elsewhere.
Only HTTPS encrypts a proxy hop. Tunnel contents are opaque.

## Build and run

From the repository root with the pinned Rust toolchain, prefetch the locked
crates once. See the [native build requirements](DEPENDENCIES.md). The separate workspace keeps the root build and CI usable with
an empty registry cache. Use separate target directories for the two binaries.

```sh
cargo fetch --locked --manifest-path proxy/Cargo.toml
cargo build --frozen --manifest-path proxy/Cargo.toml --target-dir proxy/target
proxy/target/debug/wayvex check proxy.conf && proxy/target/debug/wayvex serve proxy.conf
```

The development build adds [check FILE](../docs/specs/alpha3-check.md).
It reads the same trusted files as `serve` without opening sockets. Exit 0
means the configuration loaded, even if policy denies every target. Exit 2
indicates incorrect usage and 3 indicates a load failure. Startup reads the
files again. Published Alpha.1 and Alpha.2 binaries lack this command.

For per-grant decisions and redacted error categories, run
[`wayvex inspect proxy.conf`](../docs/specs/alpha3-inspect.md) with the
development proxy build. This command uses the startup configuration loader
without listening, resolving names or connecting.

Example proxy.conf for an owned test server on 127.0.0.1 port 18080

```text
proxy 1
listen http 127.0.0.1:1080
allow 127.0.0.1:18080
default direct
```

Supply one listener and 1–128 unique allow entries. Use numeric loopback
socket addresses, brackets for IPv6, decimal ports 1–65535 without leading
zeroes, and one ASCII space between tokens. Do not list the listener.
Replace the last line with `policy policy.wvx` to intersect the allowlist
with a v1 snapshot. Paths are relative to the configuration directory unless
absolute. Use trusted regular UTF-8 files up to 64 KiB each. At startup the
proxy evaluates each allowed destination against the same snapshot.
Direct selects the approved local endpoint. Route selects the outlet with
the exact candidate ID. Reject, unavailable and unmapped routes deny without dialing.
See [live configuration and counters](#live-configuration-and-counters). Local DNS is disabled by default. No proxy discovery or second attempt.

Wait for `proxy ready` on stderr. Choose `http`, `https`, `socks5`, `socks5h` or
`mixed` in the listen line. Mixed peeks once without consuming the byte.
0x05 selects SOCKS5 and an uppercase ASCII method initial selects HTTP.
Anything else closes the connection. There is no TLS detection, protocol
retry or system routing change. The existing offline
commands and help retain their exact output.

## Live configuration and counters

On Linux, send signals only to your own confirmed Alpha.4 serve process
after `proxy ready`. They can terminate older binaries. Keep stderr drained.
Use a trusted local directory. Place new policy, certificate and credential
files under fresh names. Check a replacement file in the same directory,
then atomically rename it over the original. Keep all files unchanged until
the acknowledgement. For example, with the PID saved in `pid`:

```sh
./wayvex check next.conf && mv next.conf proxy.conf && kill -HUP "$pid"
```

Wait for `proxy reloaded generation=N` before testing a new connection.
Generation 1 is the startup configuration. A valid replacement must keep
the bind address, protocol and listener authentication requirement. It
disconnects **all** old sessions, cancels pending setup and discards DNS
caches before acknowledging success. Reconnect clients. SIGTERM and SIGINT
retain the two-second grace for established transfers.

`proxy reload rejected generation=N` means the old permissions, sessions
and caches are still active. Restore a reviewed file and reload to roll
back. For urgent revocation stop the proxy. Validation times out after
five seconds. A timed-out worker cannot activate its result and blocks
another load until it exits. Send requests one at a time as signals can
coalesce. A delayed response is not confirmation.

Use `kill -USR1 "$pid"` for one line of aggregate counters on stderr.
Pending sessions are setting up, active sessions are transferring, closed
includes failures and cancellations, and overflow counts capacity refusals.
Admitted equals pending plus active plus closed before saturation. Payload
bytes count successful bidirectional tunnel and HTTP body writes, excluding
headers and framing. Totals persist across replacements and reset on restart.
See the [runtime contract](../docs/specs/alpha4-runtime.md).

## Explicit loopback DNS

[Alpha.2](https://github.com/KnowSky404/Wayvex/releases/tag/v0.2.0-alpha.2) adds [DNS grants](../docs/specs/alpha2-dns.md).
The published Alpha.1 binary cannot read these settings. Use an isolated
host with an owned, non-forwarding DNS fixture and synthetic TCP origins.
UDP and TCP must reach the same fixture. DNS here is unauthenticated.

```text
proxy 1
listen mixed 127.0.0.1:1080
resolver 127.0.0.1:15353
allow origin.test:18080 dns A 127.0.0.2 127.0.0.3
allow other.test:18080 dns AAAA ::1
default direct
```

- Put exactly one numeric loopback resolver immediately after the listener
  if and only if a DNS grant exists. Each grant names one exact ASCII
  authority under `.test` and 1–8 distinct bare loopback IPs matching
  the query type. Use brackets only around IPv6 in socket addresses.
  Keep all potential target sockets separate from the listener, resolver
  and every outlet. The grant gives no access by literal IP.
- Choose Direct, SOCKS5 or a mixed outlet fixed to SOCKS5. A v1 policy
  must authorize the name and **every** configured IP for Direct or
  the same SOCKS5 candidate. Authentication, framing and authorization
  precede lookup. Static pins, numeric grants and delegated names make
  no local queries. No ambient resolver, hosts file or startup query.
- On a miss the proxy sends one nonrecursive A or AAAA question. Only a
  matching, truncated UDP reply with the complete question and no records
  permits one TCP query to the same peer. Require 1–8 unique answers for
  that name and type, all approved. Reject aliases and extra sections.
  Select the first configured IP present, even if the reply orders them
  differently. Dial once. SOCKS5 receives the selected IP and original
  port. HTTP forwarding keeps the normalized name and port in Host.
- Each grant shares one positive answer until its shortest TTL expires,
  capped at 60 seconds. Zero TTL serves only this request. Waiting for an
  in-flight lookup and both transports share one second within setup.
  Never cache a failure, retry another IP or return expired data.
  Stop the process to clear all entries. To roll back, restore the last
  reviewed binary and matching configuration together.

## HTTP outlet

Use an owned loopback fixture that independently restricts destinations.
For example, configure the fixture on port 18081 to serve only the approved
test origin on 18080. Keep its endpoint distinct from the listener and targets.

```text
proxy 1
listen mixed 127.0.0.1:1080
allow 127.0.0.1:18080
outlet chosen http 127.0.0.1:18081
default via chosen
```

Place outlets between grants and selection. Use unique case-sensitive IDs
of 1–64 ASCII letters, digits, underscores or hyphens, excluding a lone hyphen.
To select by policy, replace the last line with `policy policy.wvx` and
use a v1 candidate such as `candidate chosen route 100 up`.

For fixed `default via` only, an additional `allow origin.test:18080`
delegates this exact synthetic name and port to the fixture for HTTP or
SOCKS requests. Configure that fixture with an explicit local mapping.
Wayvex sends the lowercase name without resolving it and cannot verify
the upstream's chosen IP. Use numeric grants when local IP enforcement
is required. Policy routes to HTTP, HTTPS or SOCKS5h therefore accept numeric targets only.
Local SOCKS pins cannot be delegated. No automatic fallback occurs.

For a tunnel Wayvex sends a fresh HTTP/1.1 CONNECT with only the approved
authority and Host. A complete 2xx head is required within the shared setup
deadline. Content-Length and Transfer-Encoding on success are ignored
under RFC 9110 §9.3.6. Bytes following either head are relayed once after
success. A malformed or unsuccessful CONNECT or a forward 407 fails locally
without passing on the challenge, replaying the request or trying Direct.

## HTTPS listener and outlet

Each HTTPS hop uses TLS 1.3 and carries HTTP/1.1. Choose either hop
independently or configure both. A client must verify the listener
certificate against its own expected name and trust anchor. Wayvex
verifies the upstream proxy. It never issues or substitutes a destination
certificate. CONNECT carries the original bytes, including any destination
TLS. A mixed row cannot select HTTPS.

Example with two distinct proxy identities and a synthetic HTTP origin

```text
proxy 1
listen https 127.0.0.1:1080 listener.key listener.der intermediate.der
allow 127.0.0.1:18080
outlet chosen https 127.0.0.1:18081 proxy.test pin=proxy.der root.der
default via chosen
```

- After the listener address supply an unencrypted PKCS#8 DER key, its
  matching DER certificate and any intermediates in leaf-first order.
  Use 1–8 certificates, up to 64 KiB total including five bytes of
  framing per certificate. On Linux the key must be a single-link file
  owned by the process user with mode 0400 or 0600. The owner check
  needs procfs. Other platforms reject this listener.
- After the outlet address supply a separate expected DNS name or bare IP,
  then `-` for ordinary chain verification or `pin=FILE` to additionally
  require the exact leaf certificate. Finish with 1–8 explicit DER trust
  anchors. Use only trusted test CA files. The name drives verification
  and DNS SNI, never address resolution. An IP requires an IP SAN.
  Wayvex uses the system clock for validity checks. There is no ambient
  trust, CN fallback, optional verification, or network revocation lookup.
- Use trusted directories and regular files up to 64 KiB each, one DER
  object per file. No whitespace in paths, final symlinks or duplicate
  certificates within a list. Relative paths start beside the config.
  Check the entire config before binding, including unused outlets.
  Limit HTTPS outlets to 128. Rotate trust with a validated replacement or restart.
- The listener accepts HTTP/1.1 clients that omit ALPN, including curl
  8.14.1. An offered list must contain `http/1.1`. The upstream must
  explicitly select `http/1.1`. No resumption, early data, protocol
  probes or plaintext retry. A proxy TLS failure prevents forwarding.
- The same five-second setup deadline covers both handshakes. TLS
  writes are flushed before waiting on a peer. A clean tunnel half-close
  sends `close_notify` on a TLS hop. Truncated TLS aborts the relay,
  with a reset on an opposite TCP hop. For a close-delimited HTTPS
  response Wayvex emits chunks and sends the final zero chunk only
  after authenticated EOF. Length-delimited responses finish at the
  HTTP message boundary.

## SOCKS5 and SOCKS5h outlets

For a trusted SOCKS fixture on port 18081, choose one resolution mode.
The example maps a synthetic name locally without invoking a system resolver.

```text
proxy 1
listen mixed 127.0.0.1:1080
allow origin.test:18080 127.0.0.1
outlet chosen socks5 127.0.0.1:18081
default via chosen
```

- `socks5` sends the pinned or DNS-selected IP and requested port. Pins are exact,
  compiled at startup and available to HTTP and SOCKS clients.
  For HTTP clients use synthetic names under `.test`. A v1 policy must
  select the same SOCKS5 candidate for both the name and its pinned IP.
- For `socks5h`, remove the IP from the allow row and change the outlet
  kind to `socks5h`. With fixed selection the upstream receives the approved
  lowercase `.test` name. The fixture must enforce its own local mapping.
  Neither mode converts an IP literal to a name.

By default Wayvex offers only method 00, issues one CONNECT and waits for a complete
successful reply, including the IPv4, IPv6 or domain bound address and
two-byte port. A zero bound port is allowed. Bound addresses are never
resolved or used as routing instructions. No client payload or HTTP request
head is sent until success. Negotiation failure closes the hop and returns
a local error without exposing upstream bytes or trying another outlet.

## Mixed outlet

A mixed outlet names one endpoint and selects exactly one protocol at
startup. For example, use this configuration with an owned upstream that
accepts both plaintext HTTP and SOCKS on port 18081.

```text
proxy 1
listen mixed 127.0.0.1:1080
allow 127.0.0.1:18080
outlet chosen mixed 127.0.0.1:18081 socks5
default via chosen
```

Here both HTTP and SOCKS clients reach the upstream using SOCKS5. The
member after the address must be `http`, `socks5` or `socks5h`. The selected adapter's
grant, pin and DNS rules apply unchanged. The listener's first byte
only determines the inbound protocol. Wayvex never probes the upstream
or switches protocols after a refusal.

For policy selection, give each outlet a unique ID and use `policy FILE`
instead of the fixed default. The startup snapshot selects the exact
candidate for each permitted destination. A failed dial or handshake
cannot select another group member. Nested outlets and member lists
are invalid. Use `default direct` or a Direct policy decision for Direct.

## Hop authentication

Authentication is optional and independent on each listener and outlet.
To require it, append exactly one `auth METHOD FILE` suffix to that row.
Use separate, freshly generated synthetic credentials for each hop. For
example, with the test certificates above and an owned SOCKS fixture

```text
proxy 1
listen https 127.0.0.1:1080 listener.key listener.der intermediate.der auth basic inbound.txt
allow 127.0.0.1:18080
outlet chosen socks5 127.0.0.1:18081 auth rfc1929 outbound.txt
default via chosen
```

- Use `auth basic FILE` only with `https`. Send one
  [Basic](https://www.rfc-editor.org/rfc/rfc7617.html) Proxy-Authorization
  header. Missing, duplicate or invalid credentials on a parsed request
  receive a local 407 before policy lookup or dialing. The upstream
  receives only its own configured header, once, after TLS verification.
  An upstream 407 fails the exchange without retry or challenge forwarding.
- Use `auth rfc1929 FILE` only with `socks5`, `socks5h` or a mixed **outlet**
  explicitly selecting either. Require method 02 exclusively and successful
  [RFC 1929](https://www.rfc-editor.org/rfc/rfc1929.html) negotiation
  before CONNECT. This sends cleartext credentials. Trust both endpoints
  and the isolated numeric loopback path. The password does not authenticate
  the server. Never use a real password.
- Plain HTTP and mixed listeners reject auth settings. A mixed HTTP outlet
  also rejects them. Omit the suffix for the original no-auth behavior.
  A configured method never falls back to no-auth.
- File contents are `username:password` with one optional final LF. Each
  part is 1–255 printable ASCII bytes. The first colon separates the parts.
  Keep secrets out of configuration, arguments, logs and source. Use a
  trusted directory and the same Linux ownership, permissions and link
  restrictions as for a private key. The file must be regular, at most
  512 bytes, with no whitespace in its path. The standalone token `auth`
  starts the suffix, so use `./auth` for a certificate file of that name.
  Invalid files and unsupported combinations fail before bind.
- To rotate, stage a new protected file and reload or restart. On failure, stop the
  listener, discard both synthetic credentials and restore the last reviewed
  configuration and build together. Keep authentication-required services
  stopped if that build lacks the required method.

## SOCKS5 listener

Both SOCKS spellings use the same [RFC 1928 CONNECT](https://www.rfc-editor.org/rfc/rfc1928.html#section-6)
subset. Under [method negotiation](https://www.rfc-editor.org/rfc/rfc1928.html#section-3),
a trusted no-auth listener selects 00 whenever the complete offer
includes it, even alongside GSSAPI or username/password. Method IDs
advertise capabilities. No credentials are exchanged. An offer without
00 receives FF. Clients requiring authentication must omit 00. With authentication
enabled, the listener selects 02 when offered and otherwise returns FF.
BIND and UDP return 07. Unsupported address types return 08. Policy denial
returns 02. Success reports the actual local socket address and port of
the connection to the origin or the configured proxy. A setup timeout closes the stream.

Use numeric IPv4 or IPv6 destinations from the allowlist. For an owned
synthetic domain, a SOCKS or mixed listener also accepts a separate entry
with the exact name and port followed by a pinned loopback IP, for example

```text
allow origin.test:18080 127.0.0.1
```

A pin uses a bare IPv4 or IPv6 address and preserves the requested port.
Match ASCII host labels case-insensitively. Unmapped names fail without
DNS. A name entry grants no access by numeric address. If a v1 policy is
configured for Direct, both the name and its pinned IP must independently
select Direct. The client decides whether it sends a name or an address. The
listener cannot recover a name already resolved by the client.

## HTTP

Each HTTP client connection supports one
HTTP/1.1 exchange with exactly one matching Host. On no-auth listeners a client
`Proxy-Authorization` field causes a 400 response before dialing,
including on CONNECT. Heads are limited to
16 KiB and 64 fields, with printable ASCII and CRLF. HTTP authorities
for Direct must be numeric unless an explicit DNS grant applies. A static
pin alone cannot authorize Direct HTTP, including on a mixed listener.

- CONNECT requires an explicit port, no body framing, origin credentials or
  upgrades. A successful Direct dial or confirmed upstream CONNECT opens a bidirectional tunnel.
- GET and HEAD accept no body. POST requires one decimal Content-Length.
  Use an absolute HTTP URL such as `http://127.0.0.1:18080/test?x=1`.
  An omitted port means 80. Wayvex sends the path and query over Direct
  and SOCKS, or an absolute HTTP URL to an HTTP proxy. Wayvex regenerates
  Host and sets Connection to close. Hop
  fields are stripped in both directions. Origin Authorization is
  preserved on forward requests. Never use real secrets on this plaintext
  listener. No pipelining, Expect, request transfer coding or upgrades.
- The origin must return a final HTTP/1.1 response. Interim responses and
  407 are rejected. A final response can end an upload early. Responses
  support fixed length, EOF delimiting and chunked framing with up to 16
  hexadecimal digits per chunk size and no extensions or trailers.
  Chunk boundaries are checked and sizes normalized. HEAD, 204, 205 and
  304 responses deliver no body. Invalid response heads give 502.
  Truncation or malformed framing after the head closes the stream without
  a second response or a fabricated terminating chunk.

## Shared lifecycle

At most 32 sessions share the listener. Excess connections close immediately.
Setup has five seconds. Only successful payload writes refresh the 30-second
idle deadline. Each direction has a 16 KiB buffer. On Linux SIGINT or SIGTERM
stops admission, cancels setup and allows active exchanges two seconds to drain.
Exit codes for serve are 0 for normal stop, 1 for runtime failure, 2 for
usage and 3 for configuration failure. To roll back, stop the proxy, remove
the test client's explicit proxy setting and use the default offline build.

## Experimental TCP pilot

The opt-in [controlled TCP pilot](../docs/specs/network-pilot.md) adds
an authenticated local listener restricted to one TCP destination or
an [explicit list of HTTPS sites](#delegate-an-exact-list-of-https-sites). The
ordinary build and `proxy 1` files remain loopback-only. Build separately
from the repository root using the same prefetched dependencies.

```sh
cargo build --manifest-path proxy/Cargo.toml --target-dir proxy/target/pilot --features network-pilot --frozen
pilot=proxy/target/pilot/debug/wayvex
"$pilot" pilot-check pilot.conf
"$pilot" pilot-inspect pilot.conf
```

For example, place the following files together in a private directory.
Use the [listener certificate format](#https-listener-and-outlet) and [Basic credential
file](#hop-authentication) described above. Private keys and credentials
must pass the usual ownership and permission checks.

`pilot.conf`

```text
pilot 1
listen https 127.0.0.1:18443 listener.key listener.der issuer.der auth basic client.txt
origin loopback 127.0.0.1:19443
policy policy.wvx
```

`policy.wvx`

```text
wayvex 1 100 10
candidate permit direct
candidate block reject
group allowed permit
group denied block
rule match ip 127.0.0.1 allowed
default denied
```

The origin is an exact IPv4 endpoint. The `loopback` scope is for owned
fixtures. Validation also recognizes `private` (RFC 1918) and `public`
(global unicast with special ranges excluded), both restricted to port 443.
These classes cannot establish ownership or actual reachability. Follow
the separate approval rules before any live use.

Both commands read files without opening sockets. A valid configuration
can deny all access. Only a v1 Direct decision yields `decision=direct`.
Reject, unavailable and unmapped routes yield `decision=deny`. Invalid
files return 3 and incorrect usage returns 2.

For an owned, isolated loopback fixture as above, start the listener with
`"$pilot" pilot-serve pilot.conf`. This command can open real connections.
Do not supply a live target without the [required controls and approval](../docs/specs/network-pilot.md).
The binary validates endpoint syntax and policy. It cannot verify ownership,
firewall policy or the approval window. An ordinary `serve` never accepts a
pilot file, even with the feature enabled.

- Use an explicit HTTPS proxy, require TLS 1.3, verify its certificate
  and send Basic credentials only to the listener. Only HTTP/1.1 CONNECT
  to the exact granted address and port with a matching Host can dial.
  The client must verify the origin certificate independently. CONNECT
  success confirms TCP setup. Wayvex cannot inspect the tunnel.
- The pilot accepts eight sessions including setup. The five-second setup
  and 30-second payload idle limits still apply. Each session ends after
  at most five minutes, including active transfers. No retries.
  The numeric `pilot 1` profile has no resolver.
- Use the [local signals](#live-configuration-and-counters) for status,
  policy and credential changes. Switching mode, listener, scope or
  endpoint requires a restart. A confirmed reload closes old sessions.
  A rejected reload leaves previous permissions active. On uncertain
  revocation, block egress externally and verify shutdown. SIGTERM has
  a two-second drain period.
- For rollback, stop the pilot, clear the client's proxy setting and
  return to the ordinary binary with matching, reviewed `proxy 1` files.
  Preserve revocations and test allowed and denied cases on loopback.

### Resolve a single approved name

Use [pilot 2](../docs/specs/pilot-routing.md) to **require** the name
instead of accepting the numeric origin. For an owned non-forwarding
loopback DNS fixture the complete file is

```text
pilot 2
listen https 127.0.0.1:18443 listener.key listener.der issuer.der auth basic client.txt
origin loopback 127.0.0.1:19443
dns origin.test 127.0.0.1:15353
policy policy.wvx
```

Insert `rule service host origin.test allowed` just before the default
in the example policy above. Both name and address must select Direct.
Check for `decision=direct dns=required` before starting. This is a static
decision. The authenticated client must request `origin.test:19443` and
verify the origin's DNS identity. Keep the Host header consistent.

The resolver must be an explicit, distinct loopback socket address.
Wayvex asks for one A record with recursion desired, using UDP first
and TCP only for a valid truncation. It accepts only the configured IP.
An alias, additional address, unexpected section or late response fails
closed. Many public sites use such responses. The one-second lookup
budget is part of setup. Positive answers last for their TTL up to
60 seconds. Policy replacement cancels pending lookups and clears the
cache. Changing the resolver or name requires a restart. No system DNS,
alternate dial or fallback to a numeric client request.

### Use one authenticated HTTPS upstream

The [pilot 3 profile](../docs/specs/pilot-routing.md) can send CONNECT
through an operator-controlled TLS proxy. Here is a loopback example.
Prepare the upstream certificate, root and a separate credential in the
[same formats as the ordinary proxy](#https-listener-and-outlet).

```text
pilot 3
listen https 127.0.0.1:18443 listener.key listener.der issuer.der auth basic client.txt
origin loopback 127.0.0.1:19443
dns origin.test 127.0.0.1:15353
upstream https 127.0.0.1:20443 proxy.test pin=proxy.der ca.der auth basic gateway.txt
policy policy.wvx
```

`policy.wvx`

```text
wayvex 1 100 10
candidate gateway route 100 up
candidate block reject
group allowed gateway
group denied block
rule service host origin.test allowed
rule address ip 127.0.0.1 allowed
default denied
```

Require both decisions to select the available Route candidate
`gateway`. Direct denies the request in this mode. Omit the DNS row for a
numeric client request. Inspect reports `decision=https` or `decision=deny`.
The service identity `proxy.test` is checked against the proxy certificate.
It is never resolved. Bind the proxy to the same address scope and port
rules as the origin. Keep all endpoints distinct.

Wayvex verifies TLS 1.3, HTTP/1.1 ALPN, the certificate chain, expected
identity and exact pinned leaf before sending the upstream Basic pair.
It sends a new CONNECT for the numeric origin even if the client supplied
a name. The upstream must enforce that destination independently. Verify
the origin certificate at the client. A successful CONNECT alone proves
neither the final destination nor its identity.

Use a fresh credential for each hop. Changing the upstream IP, identity,
pin or trust root requires a controlled restart. A reload with changed
trust bytes fails even when the file names stay the same. Check for an
acknowledged generation after rotating credentials. On failure, isolate
egress on both hosts and shut down as described above. No retry or Direct
fallback is available.

### Use SOCKS5 for TCP on this machine

In `pilot 2`, `pilot 3` and `pilot 4`, replace the entire HTTPS listener line
with the following line for an authenticated [SOCKS5 TCP listener](../docs/specs/pilot-routing.md).

```text
listen socks5 127.0.0.1:11080 auth rfc1929 client.txt
```

Use a separate, fresh username and password in a protected credential
file. RFC 1929 transmits them in cleartext and cannot authenticate the
listener. Use a trusted private machine, verify the listener before
connecting and stop clients before releasing the port. Never publish
this port. The remote gateway in `pilot 3` or `pilot 4` still requires HTTPS and
different credentials.

With a DNS row, select `socks5h://127.0.0.1:11080` in curl so the name
reaches Wayvex. Local resolution by the application changes the request
to an unauthorized IP. For a numeric client request in `pilot 2` or
`pilot 3`, omit the DNS row. In `pilot 4`, always send the name and never
add a DNS row. Check the protocol and intended decision before use. Verify the origin's certificate in the
application. Only authenticated TCP CONNECT is supported. A rejected
method returns 0xff, a policy failure returns REP 2, and BIND and UDP
ASSOCIATE return REP 7. Switching listener protocols requires a restart.

### Delegate an exact list of HTTPS sites

The [personal client profile](../docs/specs/daily-client.md) is for a
trusted single-user machine and an independently authorized HTTPS proxy.
Use it when the gateway must resolve the approved names, including sites
with several addresses. Neither the application nor Wayvex should look up
the site locally. For a fixed IP use pilot 1–3 instead.

For an owned loopback gateway the following `pilot.conf` grants two exact
names. This example requires a listener key, listener leaf and issuer,
separate client and gateway credentials, gateway root and expected gateway
leaf in [the specified formats](#https-listener-and-outlet).

```text
pilot 4
listen https 127.0.0.1:18443 listener.key listener.der issuer.der auth basic client.txt
upstream https loopback 127.0.0.1:20443 proxy.test pin=proxy.der ca.der auth basic gateway.txt
site origin.test:443
site second.test:443
policy policy.wvx
```

`policy.wvx`

```text
wayvex 1 100 10
candidate gateway route 100 up
candidate block reject
group allowed gateway
group denied block
rule first host origin.test allowed
rule second host second.test allowed
default denied
```

Use the authenticated SOCKS5 listener line above for SOCKS5h. A profile
has one listener and one HTTPS gateway. Check the file with `pilot-check`
and `pilot-inspect` before running `pilot-serve`. The example reports
`sites=2 allowed=2 protocol=connect decision=https dns=delegated runtime=unknown`.
This confirms the policy snapshot. Connectivity and trust checks occur at
runtime.

- Supply 1–32 distinct ASCII DNS names, one per row, each on port 443.
  Case is normalized. No suffix grants, wildcards, numeric targets,
  trailing dots or search domains. Use `.test` only with an owned
  loopback gateway. A name must appear in the file **and** select
  `gateway` in the v1 policy. An unavailable, missing or Direct decision
  grants no access. Use a deny default. List each required site explicitly.
- Name the scope of the gateway, a canonical IPv4 address and the
  expected TLS identity separately. Loopback allows any nonzero port.
  Private RFC 1918 and public peers allow port 443 or 1024–65535.
  Require TLS 1.3 and HTTP/1.1 ALPN. Verify both the root and exact
  leaf via a trusted channel. A changed pin requires a controlled restart.
- Each new tunnel sends only the approved name and port, matching Host
  and distinct gateway authentication after TLS verification. The
  gateway learns the name and must enforce final address and destination
  restrictions itself. Reject internal, special and platform destinations
  and unapproved relay. Never use a proxy that cannot enforce these limits.
  Wayvex cannot attest to the gateway's DNS answers or final address.
  Keep end-to-end HTTPS verification enabled in the application.
- Use the [client settings](CLIENTS.md) per command. Disable redirects,
  retries and bypass. The eight-session limit, five-second setup, 30-second
  idle and five-minute session limits apply here too. For urgent revocation,
  block egress independently. To withdraw one name, deny it in policy and
  wait for a successful reload. This closes **all** old sessions. A rejected
  reload retains old access. Changing the site list, listener protocol,
  gateway or its trust requires stopping and restarting with reviewed files.
  Keep revoked permissions denied during recovery.

### Use curl and Git

The [client guide](CLIENTS.md) covers per-command curl and Git settings
for both listeners, certificate checks and recovery after revocation.
For a pilot 4 profile, [generate the private files offline](CLIENTS.md#prepare-a-private-profile-offline)
from operator-supplied gateway and origin trust. You can also
[run one task](CLIENTS.md#run-one-read-only-task) with a private temporary
profile for a HEAD request, download, Git HEAD lookup or shallow clone.
The client suite requires
Git with HTTPS proxy and SOCKS5h support.
It creates a temporary Git repository and tests both clients through
one or two proxy instances on owned loopback.

### Pilot verification

After building both executables, exercise the CLI on owned loopback
with the [acceptance prerequisites](ACCEPTANCE.md#reproduce).

```sh
python3 -B proxy/pilot_check.py "$pilot" proxy/target/debug/wayvex -f
python3 -B proxy/pilot_origin.py "$pilot" -f
python3 -B proxy/pilot_dns.py "$pilot" -f
python3 -B proxy/pilot_upstream.py "$pilot" -f
python3 -B proxy/pilot_socks.py "$pilot" -f
python3 -B proxy/pilot_clients.py "$pilot" -f
python3 -B proxy/pilot_sites.py "$pilot" -f
python3 -B proxy/pilot_site_clients.py "$pilot" -f
python3 -B proxy/test_prepare_client.py "$pilot" -f
python3 -B proxy/test_use_client.py "$pilot" -f
python3 -B proxy/test_public_clients.py "$pilot" -f
WAYVEX_LONG_PILOT=1 python3 -B proxy/pilot_loopback.py "$pilot" -f
```

`test_public_clients.py` uses a fake platform only. The
[manual managed check](../docs/specs/public-check.md#check-both-real-curl-paths-manually)
has separate requirements and a fixed three-action limit. Never run it in CI.

## Verification

From the repository root with the prefetched cache, keep all proxy
commands on the same target directory. A global `CARGO_TARGET_DIR` can
otherwise put the new build elsewhere while leaving an older binary
in `proxy/target`. Use a trusted checkout with no concurrent writers.
Use the native Cargo layout without a `build.target` or `CARGO_BUILD_TARGET`
override so the debug binary lands at `proxy/target/debug/wayvex`.

```sh
set -eu
cargo fmt --manifest-path proxy/Cargo.toml --all --check
cargo clippy --manifest-path proxy/Cargo.toml --target-dir proxy/target --all-targets --frozen -- -D warnings
cargo test --manifest-path proxy/Cargo.toml --target-dir proxy/target --frozen
cargo build --manifest-path proxy/Cargo.toml --target-dir proxy/target --frozen
```

The commands above run offline. On an isolated Linux host, continue with
the [opt-in acceptance commands](ACCEPTANCE.md#reproduce) to exercise the
built binary. These include the session, shutdown and DNS transport tests.

The Python commands use owned loopback sockets. Use Linux, Python 3.11+,
curl with SOCKS support, procfs, pidfds and strace with `--kill-on-exit`
and permission to trace a child process.
The DNS test observes socket creation, accept and connect calls in the synthetic
proxy process. It verifies one TCP dial to the configured outlet and no
resolver sockets, then checks the exact SOCKS address on the fixture.
It creates its own IPv4 and IPv6 loopback endpoints and exercises the built CLI,
including deadline expiry in real time. Offline tests cover IPv6 syntax,
every head split, size limits, policy and the shared CLI goldens.

The HTTPS and authentication suites also need curl with HTTPS proxy support,
Python ssl with TLS 1.3 and the Python cryptography package. They generate temporary
synthetic test CAs, chains, keys and credentials. No test secrets are checked
in. See the [dependency and notice record](DEPENDENCIES.md) for the
reviewed Linux build inputs and test versions.

The [D3 suite](dns_loopback.py) checks DNS peers and dial counts
separately with strace, exercises A and AAAA across resolver families,
and covers authentication, policy, truncation, timeout, cancellation,
cache expiry and single-address dialing.

## BAP4 matrix

The [complete matrix](ACCEPTANCE.md) covers all 30 mode pairs,
including both mixed ingress branches and each mixed outlet member.
