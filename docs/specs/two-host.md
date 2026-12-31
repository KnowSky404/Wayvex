# Two-host HTTPS download helpers

NET-F revision 1 · C2 / R3 · follows [P1–P5](network-pilot.md)
and [T1–T3](pilot-routing.md#t1t3--authenticated-socks5-tcp).

## Purpose and limits

A single operator on two dedicated Linux x86-64 GNU machines should be able to
prepare an origin on a VPS and check one known file through each local
listener without configuring a system proxy. Implement F1 then F2 only
after independent code and security approval and merge of this contract.
Keep [P5](network-pilot.md#p5--evidence-go-decision-and-rollback) in force.
Only the owner can approve a particular infrastructure run.
During development use synthetic inputs and owned loopback only, including
all fault injection. Never include a live step in a build, test or CI job.

Use a standalone foreground HTTPS origin with **no forwarding**. This is
a narrow exception for a dedicated operator fixture at a P5 endpoint.
Only that origin may listen off loopback.
The Wayvex proxy still accepts only authenticated loopback clients.
No inbound access to the test machine and no remote management credentials
are needed. Keep the normal builds, existing CLI, live-check budgets,
archives and system settings unchanged. No new protocol, dependency,
persistent service, account, privilege changes or deployment.
The [daily client](daily-client.md) uses a separate upstream.
A direct transfer does not qualify a VPS as a proxy exit.

## F1 · prepare and serve one file

**F1a · offline setup.** Provide a single preparation command on the VPS
with no socket activity. Require canonical IPv4 literals for the dedicated
origin and the only allowed source. Use two distinct addresses in the same
P3 scope, fixed TCP 443, private before public. No wildcards, host names,
mapped or shared addresses, proxies, NAT, port remapping or implicit scope.
Use a private file or local prompt. Never infer an address from an
external service. Keep real values out of arguments, diagnostics,
test data and Git.

Use a new private directory in a trusted tree outside the checkout, with
the same file protections as [E4](daily-client.md#e4--protected-setup).
Do not traverse links, open special files or overwrite existing material.
Create a fresh, short-lived TLS server identity for just the numeric IP,
using the existing certificate library. Keep its private key on the VPS.
Prepare a fixed, non-sensitive 64 KiB object for this run. Export a small
strictly validated transfer file containing only the format version,
scope, endpoint pair, public certificate material, expected size and
SHA-256. No private keys, executable content, path choices or credentials.
Print its SHA-256 for independent confirmation. Treat even the transfer
file as private operational data. Fail on tampering or expired material.

**F1b · bounded service.** Serving is a separate, manual operation with
the F0 gate below. Select exactly one local IP. Require pre-authorized
access to port 443. Stop on permission or bind failure. Report missing
prerequisites during offline setup, without probing an endpoint.
Never request sudo, add capabilities to Python or change host settings.
Permit only the declared client source. Require TLS 1.3 and one HTTP/1.1
GET of `/wayvex-check.txt` per connection. Require the exact IP literal
in Host, with no port on 443.
Reject credentials, cookies, message bodies, ambiguous framing, other
methods, paths or authorities. Never read a path from a request. No
uploads, redirects, listing, commands, forwarding or request logs.
Limit header size, handshake, request and write times. Stop on error,
unexpected connection or expiry. Serve at most two requests in one
window. Success requires one P5 transfer per listener, with no retries.
The origin observes a pair of requests. Only the test machine can attest
the listener order. Count TCP accepts, completed TLS handshakes, valid
requests and completed writes separately. Keep firewall counters
independent of these process observations.

## F2 · use both local listeners

**F2a · offline setup.** Require an independently obtained SHA-256 for
the entire transfer file before trusting its contents. Verify its exact
format, identity, IP SAN and validity. Bind the run to the locally
hashed opt-in binary. Generate separate, fresh private profiles with
independent credentials for `pilot 1` HTTPS and `pilot 2` SOCKS5 TCP
without a DNS row. Use 127.0.0.1, numeric IPv4 authorities, a single
exact Direct grant and a reject default. No DNS, alternate address,
gateway or bypass. Verify both profiles with the actual socket-free
`pilot-check` and `pilot-inspect`. Keep the listener CA separate from
the origin. Select distinct unprivileged ports offline without reserving
or probing them. Issue temporary profiles for validation, discard their
credentials and generate fresh profiles for use. Preparation cannot
establish port availability or reachability.

**F2b · manual download.** Recheck immutable inputs before launch. After
F0, run both profiles sequentially, HTTPS first. Require a fresh ready
acknowledgement from each owned instance. A busy listener port or
missing acknowledgement stops the run before credentials are sent.
Use real curl with isolated settings, no inherited proxy or credentials,
no retries or redirects, verified TLS on each HTTPS hop, exact origin
trust and a numeric SOCKS request with `socks5://`. Pass credentials
only through protected files or stdin.
Bound time and bytes. Require HTTP 200, exact length and SHA-256 of received
content. Inspect socket metadata of owned processes only, without keeping raw
traces. Verify one client connection to its listener and one proxy
connection to the grant per success, with no other destination or
resolver. Stop on any observed or reported error. Start the second
listener only after all local checks for the first succeed. Stop and
reap the client before its listener.
Report only fixed stages, counts, digests, sizes and timing. Clean up
temporary outputs and private profiles on all normal exits and handled
interrupts. Tell the operator what remains after a hard stop.

**F2c · loopback rehearsal.** Provide a one-command demonstration requiring
neither real machine details nor owner records. Use an ephemeral owned
loopback origin, synthetic data and the same file, TLS, policy, curl,
tracing and accounting checks. Use an unprivileged ephemeral port and
require the matching non-default port in the numeric Host. No
user-selected endpoint, external bind, live file or switch to a live
scope in this path. Label it as loopback.
Exercise wrong identity, wrong credential, policy denial and recovery,
occupied listener, damaged transfer, changed files, bad result counts,
time limits, cancellation and clean repeat. Retain the P4 and T3 tests
for rotation, concurrency, stale sessions and withdrawal.

**F2d · compare receipts.** Give the operator compact, address-free
results for offline comparison. Bind each summary to the transfer and
decision digests. Require both listeners and both origin transfers,
matching digests and no failures. Reject malformed or mismatched
records. The hosts have no management channel. A single host can only
report its own observations. Comparison cannot authenticate
records, prove an independent firewall, approve another run or lift P5.

## Functional dependencies

X marks a direct dependency. The operator verifies the evidence outside
the tools. Local file validation and loopback results cannot replace it.

| Requirement | Private material | Explicit go | Origin | Profiles | Supervision | Counts |
| --- | --- | --- | --- | --- | --- | --- |
| Bound offline handoff | X | 0 | 0 | 0 | 0 | 0 |
| Prevent unapproved access | X | X | 0 | 0 | 0 | 0 |
| Serve a fixed file only | X | X | X | 0 | 0 | 0 |
| Restrict both local paths | X | X | 0 | X | 0 | 0 |
| Stop at interruption or expiry | 0 | X | X | X | X | 0 |
| Verify content and egress | X | X | X | X | X | X |

Exchanging a public certificate and a decision file costs two transfers.
It keeps the VPS key and listener credentials on their own machines.
Generate the private transfer file first, then use its digest and the
client build digest in the decision. Neither host needs a network probe
to prepare the other.

## F0 · manual decision and recovery for both roles

Before either live command, privately record the full
[P5 evidence](network-pilot.md#p5--evidence-go-decision-and-rollback).
Require explicit stage-specific owner go, an operator and stop contact,
dedicated hosts and ownership, an independently verified route and
firewall, an active bounded UTC window, independent bandwidth cap,
isolation and recovery drill, reviewed revision and exact build SHA-256,
independent code and security approvals. Public scope additionally
requires recorded private acceptance and a new decision. Leave
unconfirmed entries on hold. No generic bypass, approval in a command
argument, automatic reuse or remote admission based on a passing test.

Use a private, bounded decision record referencing the owner's evidence
and binding the stage, transfer file and exact tested binary. Require the same
record on both hosts, with separate local consumption. Confirm digests by
an independent trusted channel. The operator verifies the reviewed
source on each host. Only the client can check the actual executable.
Reject missing, malformed, changed, stale or mismatched decision data
before any network action. Consume a one-use permission locally before
the first bind or dial. Create an exclusive, durable marker. Preserve it on
bind failure, interruption and profile cleanup. Never reuse or copy
prepared state. Retire the origin key after a serving attempt. Recheck
time throughout using the UTC cutoff and a monotonic budget.
The tools can check supplied data and enforce their own limits.
They cannot authenticate external approvals, prove ownership, guarantee
routing, or replace independent host controls. Only use on trusted,
exclusive machines with synchronized clocks and controlled local files.

Cross-check both endpoint summaries against each other and independent
host counters. Collect duration, resource peaks and failures privately.
Missing evidence, unexplained activity, interruption, mismatched digests
or counts require investigation. Stay stopped, with no automatic retry. Neither
a local result nor a matching pair of summaries completes all P5 controls.
Follow the P4 emergency stop and P5 recovery procedure. Remove only the
dedicated temporary material after both processes have stopped. Preserve
the decision, consumption and revocation records. Retire temporary trust,
verify isolation and repeat the owned loopback tests before another decision.
Revert the helpers and use the original manual P5 procedure to roll back.
