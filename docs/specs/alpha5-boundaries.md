# Alpha.5 · network exposure decision

Revision 1.0 · [WVX-009](https://github.com/KnowSky404/Wayvex/issues/70) · reviewed baseline `359b647`

**HOLD wider exposure.** Continue synthetic tests on a trusted, isolated
Linux x86-64 GNU host. Keep every client, listener, resolver, upstream and
origin on owned loopback. Exclude shared hosts with untrusted processes,
port publication, LAN and Internet use. This decision changes no binary,
configuration default or release version.

## N1 · who can use the proxy

Protect credentials, destination permissions and service availability.
Trust the operator, host, file tree and fixture ownership. Treat even a
local client's bytes, upstream responses and DNS data as untrusted.
A loopback address identifies a path, not the process using it.

| Threat | Current control | Residual risk |
| --- | --- | --- |
| Another local process uses a listener or takes over a fixture port | Check fixture ownership before startup. Keep test services isolated and short lived. | Authentication is optional. Plain HTTP and mixed listeners cannot require it. A port grant cannot identify a replacement service. |
| A client or upstream collects reusable credentials | Use separate synthetic credentials per hop. Require verified TLS 1.3 for Basic. An authenticated hop cannot downgrade to anonymous access. | SOCKS password exchange is cleartext. Proxy TLS ends at the proxy. Neither mechanism guarantees the final origin's identity. |
| Slow clients occupy capacity | Setup and idle deadlines bound inactivity. The listener admits at most 32 sessions. | Active clients can monopolize slots. Aggregate counters cannot attribute abuse. |

Keep secret files private and signal access restricted to trusted operators.
A process able to replace configuration or control the proxy can change
permissions or interrupt service. See [hop authentication](../../proxy/README.md#hop-authentication).

## N2 · where a request can go

- **Unintended service access.** Allow only the exact test authorities and
  ports needed (1–128 grants). Intersect with policy when configured.
  Reject unknown destinations. Never grant sensitive local services or
  general forwarders. CONNECT is opaque. A permitted peer could relay
  traffic beyond the grant. Disable automatic redirect following in test
  clients and assess each new target separately.
- **Forged or stale DNS.** Keep resolution off unless required. For local
  DNS use one owned non-forwarding resolver and an exact `.test` name,
  port, record type and 1–8 approved loopback IPs. Check policy for the
  name and every candidate when enabled. Reject the whole answer on an
  unapproved address. Only a validated truncated UDP response permits
  TCP to that same fixture. Positive cache lifetime is at most 60 seconds.
  DNS is unauthenticated. A forged reply may still influence selection
  within the grant or cause denial of service.
- **Delegated resolution.** An HTTP, HTTPS or SOCKS5h upstream receiving a
  name controls the final mapping. Require an owned fixture with a fixed
  local mapping. Wayvex cannot verify that choice. Use Direct with a
  numeric grant when local enforcement is essential. No ambient DNS,
  automatic second hop or retry to another address.

## N3 · when to reconsider

The current controls rely on host isolation and fixture behavior. Before
changing either assumption, require a separate approved scope and threat
review covering client identity and revocation, protected transport,
resolver trust, enforcement at final egress, resource isolation and a
tested shutoff. Require negative tests for each proposed path on owned
fixtures, including denial before dial, stale state and recovery. Passing
today's loopback suites alone cannot authorize wider access.

The [controlled TCP pilot](network-pilot.md) addresses N3 separately.
Its [routing rules](pilot-routing.md) and [client tests](../../proxy/CLIENTS.md)
leave the Alpha boundary unchanged. Each infrastructure trial requires
its own evidence and explicit P5 go decision.

The planned [personal client mode](daily-client.md) would require explicit
application settings and an authorized HTTPS proxy for exact sites.
The proposed S4 [manual public check](public-check.md) would cover only
the fixed managed path. Neither qualifies operator infrastructure under P5.

## N4 · containment and recovery

1. On an unexpected decision, loss of fixture ownership or uncertain
   revocation, stop clients and disable automatic restarts and reloads.
   Stop the proxy and verify exit. SIGTERM allows two seconds for active
   transfers. Isolate the fixtures immediately if draining is unsafe.
   Bytes already sent cannot be recalled.
2. A rejected reload leaves old permissions, sessions and caches active.
   For a routine correction under intact trust, restore reviewed files
   atomically and wait for the new generation acknowledgement. Successful
   [replacement](alpha4-runtime.md) closes all old sessions and clears
   caches. If acknowledgement is missing, stop and verify exit.
3. Remove explicit client proxy settings and stay offline if trust is
   uncertain. To restore service, verify the previous binary against a
   trusted digest and restore its matching configuration and referenced
   files. Recheck grants for revoked access and rotate suspect credentials.
   Keep signal automation disabled for Alpha.3.
4. Run `check` and `inspect` before starting a fresh process. On owned
   fixtures verify an allowed request, denial with zero origin connections
   and rejection of revoked access before reconnecting clients. On any
   discrepancy stop again. Reverting this document grants no new access.

## Verification

Use the [proxy suites](../../proxy/README.md#verification) and
[isolated matrix](../../proxy/ACCEPTANCE.md). For N1 verify authentication
before dial, credential isolation and capacity. For N2 check mixed DNS
answers, policy rejection before query and no retry. For N4 run
`proxy/reload_loopback.py` for rejection, rotation and in-flight cache
invalidation. Run `python3 -B scripts/test_first_use.py ALPHA4 ALPHA3`
with verified proxy binary paths to exercise a downgrade on synthetic
peers. N3 requires independent review of the remaining trust assumptions.
