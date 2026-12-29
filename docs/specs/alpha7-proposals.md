# Alpha.7 · protocol admission decisions

Revision 1.0 · C2/R2 · base `a241192` · [WVX-011](https://github.com/KnowSky404/Wayvex/issues/72)

**Hold both runtime proposals.** Keep [TCP](alpha-runtime.md) and the
[Alpha.5 isolation requirements](alpha5-boundaries.md). No new listener,
outlet, dependency, peer execution or release. The scenarios below are
hypotheses. The issue supplies no trial showing an unmet requirement.
Collect a reproducible synthetic task and its acceptance criterion before
opening an implementation request.

## U1 · SOCKS5 UDP ASSOCIATE

A client developer may need to test a datagram application that depends
on message boundaries. A TCP tunnel cannot preserve that contract.
[DNS fixture queries](alpha2-dns.md) serve only the proxy's own name
resolution. They grant no client permission to forward datagrams.

**Contract for review.** Keep ASSOCIATE and BIND unsupported with reply
07. Any future ASSOCIATE proposal must bind each association to a single
authenticated control connection and approved client endpoint. Require a
separate numeric loopback destination and port grant per datagram and
accept replies only from that granted peer. No name delegation, fragments,
broadcast, multicast or fallback. Specify finite packet size, queue,
association count, rate and idle limits before approval. Close on control
loss, revocation or shutdown and discard queued data. BIND stays separate.

**Security decision.** Hold. A control connection alone cannot establish
datagram origin. Without source checks, resource budgets and revocation,
an association risks misdelivery, reflection and exhaustion. Require an
independent security review of these controls before a runtime change.

| Isolated case | Required observation | Evidence |
| --- | --- | --- |
| SOCKS5, SOCKS5h and mixed ingress × Direct and SOCKS5 outlet, granted name | Both commands return 07 before DNS or dial. No datagram socket. | Current negative test U1 |
| Allowed TCP CONNECT on owned IPv4 and IPv6 fixtures | Existing transfer and explicit DNS rules still work | Current TCP and DNS suites |
| Independent datagram client and echo fixture, both IP families | Exact message boundaries and authorized replies only | Pending separate approval |
| Wrong source, denied port, oversized or fragmented message, overload | Drop without forwarding or unbounded buffering | Pending separate approval |
| Control loss, reload, expiry and stop during traffic | No stale association or delivery after revocation | Pending separate approval |

## P1 · outbound VLESS over REALITY

A client developer may need compatibility with a controlled TCP service
that requires this exact profile. Confirm that the supported proxy hops
cannot meet the task. Review the two layers independently.

- **VLESS framing.** Keep the [codec](offline-vless-codec.md) private to
  synthetic tests. The proposed profile is outbound TCP with empty flow.
  An identifier carries no proof of identity. Reject other operations,
  versions and flows. No standalone plaintext outlet or Vision support.
- **REALITY transport.** Keep the [deferred contract](deferred-reality.md)
  and [S0](secure-transport-s0.md) on hold beyond design review. Require
  strict service authentication and additional peer identity on the same
  connection before releasing application data. No downgrade or retry.
  Use only an independently approved, pinned [reference peer](reference-peer.md)
  in an isolated fixture if separately authorized.

**Security decision.** Hold framing integration and transport independently.
A parser pass cannot establish peer trust. The same-connection identity
requirement and reference executable provenance remain open. Require
independent security approval of each layer and their composition.

| Isolated case | Required observation | Evidence |
| --- | --- | --- |
| Synthetic TCP headers and malformed variants | Bounded decoding, reject invalid operations and flows | Current private codec suite only |
| Owned peer and fixed origin, IPv4 and IPv6 | Both identities verified before duplex TCP transfer | Pending separate approval |
| Invalid peer identity, trust failure or unsupported flow | No application data, fallback or second attempt | Pending separate approval |
| Malformed response, timeout, half-close and cancellation | Bounded cleanup with no sensitive diagnostics | Pending separate approval |

## P2 · verification and rollback

Run the [proxy verification commands](../../proxy/README.md#verification)
and [matrix](../../proxy/ACCEPTANCE.md) on owned loopback only. The
`deferred_protocols_cannot_select_a_listener_or_outlet` test exercises
`check` and `inspect` with both IP families. It compares a working TCP
configuration with unsupported listener and outlet tokens. Require exit 3,
empty stdout and redacted errors. U1 uses
`test_bind_and_udp_associate_rejected_before_dns_or_dial` with socket tracing.
Run `cargo test --workspace --frozen` for the private codec regressions.

Record independent review results per proposal in the PR. Passing current
tests establishes refusal and existing behavior only. Positive interoperability
remains unverified for both proposals. Revert the tests and documentation
to roll back this review. No runtime or persisted state changes.
