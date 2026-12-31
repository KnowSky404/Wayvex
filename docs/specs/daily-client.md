# Daily HTTPS clients with a trusted proxy

NET-E revision 1 · C2 / R3 · no new wire protocols

## Purpose

Support exact HTTPS sites that change addresses, depend on other sites or
return more than one address. Keep direct pilot mode for operators who
need to enforce a particular destination IP. Use a separate delegated
profile for ordinary requests through an authorized HTTPS proxy. Keep the
current default, Alpha, DNS and pinned profiles unchanged. No transparent
redirection, system configuration, persistent client settings, broad
destination permissions, anonymous listeners, new dependencies or
protocols.

This contract adds one opt-in personal use exception to the
[controlled pilot](network-pilot.md) and its [routing stages](pilot-routing.md).
Keep [the Alpha boundary](alpha5-boundaries.md) and all existing file
formats intact. P5 still governs both private and public infrastructure
qualification. Only S4 below extends the manual [public check](public-check.md).
No changes to CI, archives, system routing, protocol priorities or publication.
The operator decides whether a particular proxy and site list are trusted.
A check or policy file cannot establish that trust.

## E1 · make delegation explicit

After D/R/T/U and independent review and merge of this contract, add a
separate file accepted exclusively by the three pilot commands in the
opt-in build.

```text
pilot 4
listen https LOOPBACK:PORT KEY CERT auth basic CLIENT_FILE
upstream https SCOPE IPV4:PORT IDENTITY pin=LEAF ROOT auth basic UPSTREAM_FILE
site NAME:443
policy POLICY_FILE
```

T1's authenticated local SOCKS5 listener may replace the HTTPS listener.
Keep the existing TLS 1.3, identity, ALPN, certificate pin and credential
separation rules. Use one fixed IPv4 peer in one explicitly named scope.
Use P3 address classes and canonical forms for the gateway. Exclude the
listener. Allow port 443 or 1024–65535 for private and public gateways,
and any nonzero port on loopback. Keep RFC 1929 passwords on loopback.
Use a dedicated listener. Never fall back to unauthenticated access.

Require 1–32 distinct exact names, matched after D2 normalization. No IP
literals, wildcard or suffix grants, alternate ports or synthetic
aliases for an IP. Reject duplicate, invalid and device-local names per
D2. Also reject `.invalid` and `.onion` including their apex. Permit `.test`
only with a loopback gateway for synthetic fixtures. Reserve
`example.com:443` for S4 during public testing. Intersect the exact site
list with the v1 Route decision selecting the candidate named `gateway`.
Deny a Direct decision or unmapped name without ever resolving it locally.
Retain the complete immutable profile even if all sites are denied.
Check and inspect must not open sockets. Report `sites=N allowed=M`,
`protocol=connect|socks5`, `decision=https|deny`, `dns=delegated` and
`runtime=unknown` on inspection. Use deny when no sites remain.
Do not print site names, peers, configuration contents or private data.

## E2 · one independently verified proxy

Authenticate the client before authorizing the exact destination.
Require the name from the client and a matching Host for HTTPS CONNECT.
Check the selected route before dialing and verify the connected peer.
Only the approved TLS proxy can receive an outbound connection. Send
one newly rendered, authenticated HTTP/1.1 CONNECT with the approved
name and port after peer, certificate and ALPN checks. Never forward
client credentials or headers. No fallback on rejection, timeouts or
name resolution failure. No forwarding of client tunnel data before a
valid proxy success. The application always checks the origin TLS identity
and each redirected site separately. Disable automatic redirects.

DNS and final address enforcement move to the explicitly trusted proxy.
It learns the requested name. It must be authorized, independently restrict
the final host and port and enforce permitted global unicast addresses on
all A and AAAA answers and the actual connection. Reject rebinding,
mapped addresses, link-local, private, loopback, special-purpose,
metadata and platform services. Prevent unapproved relay. Only owned
synthetic gateways in isolated tests may map `.test` names to their own
loopback origins. Only end-to-end TLS can authenticate the origin to the
application. The local client
cannot attest to the proxy's DNS results or final peer. Do not use
delegation for a pinned-IP trial.
Do not treat either local protocol as an HTTPS content filter.

## E3 · isolation, recovery and operator use

Retain P4 limits and revocation. Reject in-place changes to mode, listener,
upstream trust or site list. Switch grants using a controlled stop and
restart. Acknowledge successful policy and credential rotation only after
old sessions are gone. Test both listeners with real clients, multiple
simultaneously allowed and denied sites, case normalization, no local
queries, unavailable upstream, bad trust, wrong credentials, revocation,
partial policy denial and zero direct attempts. Check the complete
received CONNECT and tunnel stream. Keep two names active while revoking
one, with additional setup pending. Prove that only the retained site can
reconnect after acknowledgement. A rejected reload must preserve the
previous state. Repeat U1–U2 for both listeners via the delegated gateway,
including independent TLS verification and client socket checks.
Retain the 5-second setup, 30-second idle and 300-second total limits and
eight slots. Large transfers or long Git operations may exceed these limits.
Recover as in P4–P5.

Ordinary personal client use is limited to a trusted private machine,
an operator-authorized HTTPS proxy, sites the operator may access and
explicit per-application settings. A user visiting a public site need
not control that site. No destructive tests, scans or failure probes
against third parties. Keep private material and live endpoint details
out of tests, logs and public issues. Never use an actual customer request
for a failure test. Stop clients before releasing the port. Limit clients
to their loopback proxy and Wayvex to its selected gateway. On uncertain
revocation, block egress externally, stop and verify exit, rotate exposed
credentials and restore only reviewed settings with revocations intact.
No production rollout or release. Live infrastructure qualification
remains separate from daily client behavior.

## E4 · protected setup

Document how to prepare a private directory, proxy TLS material,
credential files, policy, a command-scoped curl configuration and an
isolated Git configuration. Provide an offline setup helper. Never read
or modify a user's existing client configuration. Refuse unsafe output
permissions, links (including dangling ones) and overwrites. Create
directories at 0700 and files at 0600. Issue short-lived listener
material on the operator's machine. Separate listener, gateway and
origin trust. Generate a strong, random URL-safe pair for each listener.
Write only this pair to protected curl and Git configurations.
Read the separate gateway credential from a protected file. Never copy
it into application settings. Reject unsafe path characters and any
configuration injection. Obtain the gateway trust root and leaf pin
independently, without connecting to an unverified endpoint. Keep
credentials out of arguments, process environments and diagnostics.
Check generated files with the reviewed binary and automated negative
tests. Include start, status, shutdown, rotation and recovery instructions.
No installation, account access or changes to system certificates.

## E5 · one command for a read-only task

After E4, provide an optional local client helper to run one HTTPS HEAD,
one file download, a Git ref lookup or a fresh read-only clone through
either listener. Use the same E4 inputs and a fresh private profile for
each run. Accept only a simple HTTPS URL for an explicitly listed host
on 443. Exclude embedded credentials, queries, fragments, ambiguous URLs
and client options. Never accept arbitrary commands or enable an account.

Require the child process's own ready acknowledgement after binding.
A listening port alone cannot authenticate the proxy. Terminate the whole
client process group if the proxy exits unexpectedly. Retain U1
isolation and certificate verification with a trusted origin CA bundle.
Ignore proxy bypass, client configuration and credential helpers.
Forbid redirects and automatic retries. Keep secrets, headers,
payloads and raw errors out of diagnostics. Report a verified final status,
file digest, exact ref or clone object ID. Disable URL globbing. Require
a complete HTTP 200 download with unambiguous length and a size limit.
Reject partial or truncated transfers. Hash the saved file. An observed
digest needs a trusted comparison value to prove file integrity.

Use only new private output and keep partial results separate from
successful ones. Treat downloads and repositories as untrusted. Limit
clones to a shallow single branch via smart HTTPS on the approved site.
Use no checkout, templates, hooks, alternates or submodules. Check HEAD
and object connectivity offline. Leave no remote, proxy settings or
credentials in the result. Later commands outside the helper require
separate proxy settings.

Use bounded deadlines, stop clients before the listener and reap children
on cancellation or failure. Clean up private scratch files and partial
output. Test real curl and Git, a complete file and an actual Git object
transfer on owned loopback with each listener. Check the result offline.
Verify denial, zero credentials at an occupied port, invalid trust,
unchanged pre-existing output, oversized and interrupted transfers,
invalid HEAD, clone cancellation, cleanup and no direct fallback. This
helper cannot be used to extend the public test budget.

## S4 · real managed client check

After independent review and merge of this scope and a successful S1–S3
trial, qualify both real curl paths. The S4 tool and all prerequisites
must be independently reviewed and merged before any live S4 attempt.
Require the full isolated suites on the exact new build first. Retain S1–S3
except for the following explicit changes. Use only the managed platform
and the same `example.com:443` HTTP/1.1 `HEAD /`, trust, supervision and logging.
Replace the two-attempt limit on the S4 build with three separate manual
actions in order. Run one baseline, then one authenticated local HTTPS
attempt and one authenticated local SOCKS5h attempt. Never run a second
baseline or S1–S3 pilot attempt on the S4 build. Stop at the first failure.
No retries, redirects, downloads, third-party credentials, service
registration, real Git accounts, other targets or CI.

Use a temporary owned, authenticated TLS 1.3 upstream on numeric loopback.
In place of the numeric adapter grant, use only the single exact site
grant on the delegated profile. Require a pinned leaf, verified identity
and HTTP/1.1 ALPN. Accept one exact CONNECT for `example.com:443`
with the expected temporary upstream identity. Reject other input without
contacting the platform. Discard all incoming headers. Open one separate
fixed tunnel over the platform as in S2. For S4 only, rely on S2 platform
trust in place of E2 final egress controls. This cannot confirm the
platform's DNS answers or actual final address. Return success to Wayvex
and exchange opaque tunnel data only after the platform accepts the tunnel.
Run curl with `-q` first in an isolated environment. Use a separate
temporary CA for the local HTTPS listener.
For SOCKS5h, require remote name delivery and RFC 1929. Permit only
connections to the local listener with no client DNS traffic. No proxy
bypass or ambient credentials. Use HTTPS only and HTTP/1.1.
Use one explicitly selected platform CA bundle across all three actions,
including the baseline. Verify origin TLS with this bundle. Pass
temporary credentials using a private file or stdin. Do not log headers or
payloads. Test with a fake platform before the live check. Include refusal,
a bad certificate, a malformed or oversized response, cancellation and
cleanup. Require zero platform connections for wrong gateway identity,
credentials or target. Trace only the owned client's socket operations.

Suppress CONNECT headers. Use a bounded pipe for the HEAD response.
Require a normal curl exit and exactly one complete final 2xx head.
Reject interim, multiple, partial, redirected or malformed responses.
Limit the total origin headers from curl to 64 KiB, including separators. Enforce the
same status, framing and cleanup rules as S1. This bounds accepted output
and supervisor input. curl may buffer more internally before rejection.
Do not rely on a maximum body size to cap response headers. Supervise
all processes and use only ephemeral private files. Check separate TLS and
HTTP outcomes, attempt counts and cleanup. Stop on any failure. Revert
this check to withdraw its permission. No direct public connectivity or VPS claim follows.

## Implementation order

| Requirement | File and grants | Transport | Reload | Client files | Manual check |
| --- | --- | --- | --- | --- | --- |
| E1 explicit permission | X | 0 | 0 | 0 | 0 |
| E2 verified gateway | X | X | 0 | 0 | 0 |
| E3 denial and recovery | X | X | X | 0 | 0 |
| E4 per-command use | X | 0 | 0 | X | 0 |
| E5 one command | X | X | 0 | X | 0 |
| S4 managed paths | X | X | 0 | X | X |

Keep authorization and transport together for E1–E3. Land E4, E5 and S4
in separate changes after that. Use only synthetic data
and owned loopback for automated tests. Stop at any missing review or
failed check. To withdraw the new scope, stop the clients and proxy,
discard the private profile, restore a reviewed build with delegated mode
disabled and revert the exception. Retain all prior revocations.
