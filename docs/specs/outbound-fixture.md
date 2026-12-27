# Outbound fixture contract and provider screening

Draft for independent review against [the alpha design](deferred-reality.md)
at Wayvex `60b43c57607eb1e83360f804282f5e87d70a6c3610fea86f09492f34e33073a3`.
The [A01 input and outcome contract](fixture-input.md) records the fixture
decisions. A01 implementation tests and A02 remain open. This proposal
grants no implementation or release approval. The existing codec is request-only, test-only and unauthenticated.

## A01 · One fixture, one policy decision

The proposed fixture uses a separate typed input. It leaves the v1 grammar,
`validate`, `explain`, help, version and their outputs intact. A future
opt-in harness supplies the following values once. Reject duplicate, missing
or unknown fields, unsupported versions and implicit defaults before binding.

| Required input | Admitted value |
| --- | --- |
| Fixture version and profile | Version 1 of this separate contract, TCP, VLESS, REALITY and an explicitly empty flow. Reject Vision. |
| Listener, reference peer, destination | Three distinct owned socket addresses, each using literal 127.0.0.1 or ::1 and a nonzero port. The harness reserves the endpoints and verifies ownership. Reject other addresses, names, mapped addresses and scope IDs. |
| Policy | One complete validated v1 snapshot and one route candidate ID bound to that peer. The policy target is the fixed destination IP. No separately supplied routing target. |
| Identity | One opaque fixture handle for the ephemeral client identity and expected peer parameters. Resolve only through the harness. No secret in an argument, file path, trace or error. |

The harness must also own any auxiliary server target. Confine the entire
fixture to loopback with external egress and DNS unavailable. A loopback
address alone gives no assurance of ownership. No user profiles or general
destination selection. Pin a single snapshot for the fixture lifetime.
Changing it requires stopping and revalidating the fixture.

| ID | Injected condition | Required observation |
| --- | --- | --- |
| A01.1 | Invalid input, unavailable default, invalid route binding or unsupported flow | `invalid_config`, zero binds, secret resolutions and outbound attempts |
| A01.2 | Matched reject, unavailable match, direct choice or another route wins, including through the default | `policy_denied`, zero outbound attempts and secret resolutions. Never try another member after policy selection. |
| A01.3 | Missing identity on an allowed route | `identity_unavailable`, zero outbound attempts |
| A01.4 | Selected bound route, admitted session, valid handle | One attempt to the configured peer. Keep the VLESS header and application bytes outside the TLS writer until peer authentication succeeds. |
| A01.5 | Attempt 33 with 32 active sessions, including pending handshakes | `overloaded`, no additional identity resolution or outbound attempt. Recover one slot after a session closes. |
| A01.6 | Existing offline commands with the same synthetic inputs before and after integration | Identical stdout, stderr and exit status. Include deliberate rejection, errors 2 and 3, and unavailable match 4. |

Use an injected connector counter, identity resolver counter, monotonic
clock and byte-counting sink. Check the counters after cancellation as well.
Any static or policy rejection terminates startup before binding. At runtime
emit at most one fixed terminal reason per session, without nested provider
errors, input values, IDs or payload. Keep existing offline exit codes
separate from these internal reasons. Use the [fixture contract](fixture-input.md)
for invocation, serialization, identity lifetime, failure precedence and
A01.7–10. The harness owns the fixture context and its shutdown.

## A02 · TLS library feasibility

The [client interface assessment](provider-boundary.md) compares rustls
and OpenSSL and defines the evidence needed to revisit this decision.

Screened the public API documented for **rustls 0.23.49**. No library was
added or executed. The [release listing](https://docs.rs/crate/rustls/0.23.49)
records multiple December 2026 updates and offers Apache-2.0, MIT or ISC.
This is preliminary maintenance and license evidence. Before selecting any
license, verify the exact archive, source revision, bundled files and notices
for the resolved graph against the project's MPL-2.0 obligations.

| Question | Evidence and disposition |
| --- | --- |
| Can the client construct a protocol-specific first flight consistent with its TLS transcript? | [ClientConfig](https://docs.rs/rustls/0.23.49/rustls/client/struct.ClientConfig.html) offers key share selection. [CryptoProvider](https://docs.rs/rustls/0.23.49/rustls/crypto/struct.CryptoProvider.html) supplies primitives. Neither reviewed interface establishes the required authenticated first flight. Hold integration pending a supported interface and independent conformance evidence. |
| Can an exporter or buffered write bridge the gap? | [ClientConnection](https://docs.rs/rustls/0.23.49/rustls/client/struct.ClientConnection.html) requires handshake completion for the exporter and can buffer plaintext before completion. Do not enqueue even a header before explicit authentication. Disable early data, resumption, key logging and secret extraction for this fixture. |
| What would be distributed? | [Default features](https://docs.rs/crate/rustls/0.23.49/features) include logging, TLS 1.2 and aws-lc-rs with native dependencies. A specific backend, exact versions, features, target support, native build inputs, checksums and notices remain unverified. |
| Which failures need dedicated tests? | RustSec [0346](https://rustsec.org/advisories/RUSTSEC-2026-0346.html) and [0348](https://rustsec.org/advisories/RUSTSEC-2026-0348.html) list fixes from 0.23.46 on this line. Test diagnostic secrecy and pre-authentication allocation bounds independently. Recheck all advisories for the final lock and target. |

No supported REALITY integration has been demonstrated by this screen.
Reject any approach that relies on disabling authentication, editing
serialized TLS records behind the provider, or a plain TLS fallback.
Require independently reviewed protocol evidence, a pinned owned peer
build with provenance and a separate response framing contract. The
[offline wire references](offline-vless-codec.md) only cover request facts.
The reference peer must remain external to the Wayvex product.

## A03 · Acceptance observations after approval

- A03.1 Check duplex byte counts and equality in memory. With either side
  half-closed, drain the opposite direction until EOF or the idle deadline.
  Exercise fragmentation and coalescing at the response header boundary.
- A03.2 For wrong peer identity, pre-authentication failure or the shared five-second
  connect and handshake deadline, require zero VLESS and application writes,
  one terminal reason and no retry. With valid transport but rejected VLESS
  credentials, require zero delivery to the destination. Do not infer
  credential acceptance from a successful TLS connection.
- A03.3 For malformed, oversized or truncated responses require zero
  downstream payload, no fallback and closed streams. Test at the limit and
  one byte beyond each agreed framing limit.
- A03.4 Exercise 30 seconds of inactivity, cancellation during each wait,
  and shutdown during blocked writes. Stop accepting immediately and verify
  zero live tasks, open fixture streams and retained permits within the
  two-second grace period. Measure provider allocations separately from the
  two 16 KiB relay buffers per session.

These observations are pending. Keep [A04 and release checks](../releases.md)
blocked until independently reviewed evidence is tied to the integrated
revision. Roll back the proposal by reverting the documentation change.
