# Controlled TCP egress pilot

NET-01 revision 4 · C2 / R3 · design baseline `89986f1`

## Decision

**Develop in isolation. Hold infrastructure trials.** After independent code and security
review and merge of this contract, implement P1–P5 in the separate proxy
workspace. Prove each change offline and on owned loopback before merge.
Only the manual trials below, the [public HTTPS check](public-check.md)
and the [opt-in personal client](daily-client.md) can go beyond [A68](alpha3-safety.md) and
[N3](alpha5-boundaries.md). An approved design, a build, a merged PR or a
passing loopback suite alone never authorizes a live run.

The first user is one operator on a trusted dedicated Linux x86-64 GNU
host. The goal is a reproducible file download through a local client and
one owned, non-forwarding HTTPS origin on a different machine. Direct
retains the operator's network exit. There is no public listener, general
web access, DNS, upstream, interception, system routing or production use.

## Contract and acceptance

### P1 · opt in at build and invocation

Keep the root library free of I/O, root CLI offline, normal proxy build
loopback-only and default CI synthetic. Use a non-default `network-pilot`
feature in the proxy workspace, separate output directory and explicit
`pilot-check FILE`, `pilot-inspect FILE` and `pilot-serve FILE`. Do not
include these builds in Alpha archives. Never let ordinary commands or
`proxy 1` select pilot behavior, including on reload. Land validation first.
Keep pilot serving unavailable until all runtime controls are in place.

Use a separate four-line file. The uppercase fields below are placeholders.
Use the existing HTTPS listener grammar and file protections.

```text
pilot 1
listen https LOOPBACK:PORT TLS_MATERIAL auth basic CREDENTIAL_FILE
origin SCOPE IPV4:PORT
policy POLICY_FILE
```

Compile one immutable scope and endpoint even when policy denies access.
Use the same loader in all three commands. Check and inspect open no
sockets. Inspect reports the static CONNECT decision without disclosing
input values or promising runtime success. Reject extra fields, missing
authentication, additional grants, resolvers, outlets and implicit defaults.
Keep the trusted file tree and signal access private.

### P2 · one authenticated local client

Bind only to a numeric loopback address and admit only loopback peers.
Require TLS 1.3 and Basic with a unique ephemeral secret in a protected
file. The client verifies proxy identity before sending credentials.
Authenticate before dispatch. Accept only HTTP/1.1 CONNECT with a matching
Host and the exact numeric target. Reject ordinary forwarding, malformed
framing, missing or incorrect credentials and alternate authorities before
any target dial. Never forward proxy credentials. Do not record secrets,
headers, payloads, request targets or configuration text in diagnostics.

CONNECT is opaque. The client must separately validate the origin's IP
subject alternative name against its test root, disable redirects and
proxy bypass, and verify a known file digest. A bad origin certificate
fails **after** TCP establishment. Stop before sending an application
request. A client that ignores these requirements can send arbitrary bytes
to the allowed peer. Use only a dedicated origin with no relay capability.

### P3 · final destination

| Scope | Only permitted endpoint | Run boundary |
| --- | --- | --- |
| `loopback` | IPv4 loopback, nonzero port, distinct from listener | Owned synthetic fixture |
| `private` | One RFC 1918 IPv4 address, port 443 | Approved isolated two-host trial |
| `public` | One global unicast IPv4 address, port 443 | Separately approved public trial |

Require canonical dotted decimal and decimal port. Reject IPv6 including
mapped addresses. For public scope exclude all special-purpose ranges,
including unspecified, private, shared, loopback, link-local, documentation,
benchmark, multicast and reserved space. For both live scopes independently
exclude metadata and platform services, local interfaces, forwarding,
translation and unexpected routes at the host boundary. An address class
cannot prove ownership. Permit the client to reach only the loopback
listener. Constrain Wayvex egress outside the process to the approved
peer and port. Verify this rule before allowing traffic.

Intersect the exact grant with the v1 IP decision. Only Direct may dial.
A valid deny policy must load for revocation. Check the selected endpoint
again at the final dial and check the socket peer before reporting success.
No name lookup, delegation, alternate address, redirect handling or retry.
Trace only socket operations on the owned test child. Require zero resolver
calls and zero destination dials for denial, one target dial for a successful
request, and no fallback on refusal or timeout. Cross-check origin counts.

### P4 · bounded access and revocation

Use the existing five-second setup budget and 30-second payload idle limit.
Bound the single test identity to eight concurrent sessions including setup
and five minutes total per session. Limit bandwidth independently on the
trial host. Test overflow, timeout, recovery and sustained traffic. A local
process can occupy slots before authentication, so shared hosts remain out
of scope.

Reject reloads across modes, scopes, endpoints or listeners. For valid
credential or policy replacement, stop admission, cancel and join pending
and active sessions, discard old state, then acknowledge the new generation.
Verify old credentials and revoked grants cannot dial after acknowledgement.
A rejected reload leaves **old access live**. On missing acknowledgement,
uncertain revocation, unexpected traffic or lost ownership, immediately
block egress independently, disable automatic restart and reload, stop the
process and verify exit. SIGTERM permits two seconds of drain. Do not rely
on it for immediate containment. Rotate exposed secrets.

### P5 · evidence, go decision and rollback

1. Run root and proxy checks, the [isolated matrix](../../proxy/ACCEPTANCE.md)
   and pilot failure paths on owned loopback. Exercise both ordinary and
   feature builds, rejected mode switches, certificate failures, stale
   sessions and shutoff. Record synthetic results separately from live ones.
2. Before each live stage, privately record Owner go or hold, exact build
   digest, operator, dedicated hosts, ownership of the endpoint, route and
   firewall verification, test window, bandwidth limit, stop contact and
   recovery drill. Require independent security review of these assumptions
   and code review of the tested revision. Missing evidence means hold.
   Keep endpoint details and credentials out of Git, PRs and logs.
3. First run private, then repeat on public only after private acceptance
   and a new go decision. Verify one allowed transfer, rejected controls
   with zero origin arrivals, credential rotation, interruption, recovery
   and emergency isolation. Keep any negative requests inside controlled
   fixtures. Compare client digest, socket counts and origin observations.
   Stop at the end of the window. Record failures, resource peaks and
   duration. A sustained trial needs an approved window covering it.
4. Remove client settings, restore the verified loopback binary and
   matching reviewed files, preserving revocations. Repeat allowed, denied
   and revoked cases in isolation before resuming. Stay stopped if unsure.

## Later pilot formats

The [routing contract](pilot-routing.md) defines explicit opt-in DNS and
upstream formats and their client tests. Those exceptions apply only to
the new formats. Keep the original `pilot 1` file and behavior unchanged.

The [daily client contract](daily-client.md) separately permits
an exact site list and delegated DNS via an authenticated HTTPS gateway.
Its E1–E5 requirements supersede P2–P3 numeric forwarding for `pilot 4`
only. P5 remains required for operator infrastructure trials. S4 has its
own manual request budget.

The [two-host helpers](two-host.md) are scoped to the manual P5 trial.
Only the dedicated static HTTPS origin can bind the approved address.
Use one direct transfer per listener and compare both host summaries.
Keep independent host controls and the P5 go decision for each stage.

## Subsequent work

In order, review explicit DNS with final address checks, one authenticated
remote proxy with enforced final egress, daily client workflows, individual
protocol extensions, TUN and signed distribution. Each needs its own
contract, negative tests, recovery and review before changing scope.
Keep [protocol holds](alpha7-proposals.md), [release checks](../releases.md)
and [maintenance commitments](../distribution.md) in force. No dependency,
deployment, tag, signing or publication permission is implied.
