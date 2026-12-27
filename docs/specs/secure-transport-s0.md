# S0 · Independent secure transport design

Revision 1.0 · Draft for review · C2/R3 · Base
`400ad8ece266e7ce3b459a4995f02d692ed04e33db8d1d2f1aceaa97ea8f003d`

**GO for design review only. HOLD S1–S4 and Alpha.** This document
proposes a boundary. It selects no provider and authorizes no code,
dependency, fork, execution or release. The [Alpha contract](deferred-reality.md)
still requires Wayvex's own TCP-only, empty-flow VLESS over REALITY
interoperability. Existing offline behavior and private test exceptions
stay unchanged. Earlier [maintenance estimates](tls-maintenance.md) for
a fork are historical. A fork is outside this proposal.

**First decision.** Can one connection to the pinned reference satisfy
both ordinary strict service authentication and the additional required
peer identity, through documented, reviewable interfaces? A02 needs
evidence for both checks on that same connection. No such evidence is
established here. If the conditions conflict, stop and return the
conflict to the Owner. Never substitute ordinary TLS for Alpha or
relax either condition to obtain a passing result.

## S0.1 · Ownership and design choices

Wayvex owns configuration, policy, admission, lifecycle, product framing,
protocol decisions and the decision to release application data. Keep the
reference peer external. Independently author requirements and tests
from public standards and licensed references. Do not copy, link or
embed a peer engine. Use maintained, independently audited cryptographic
primitives and certificate path validation in either design.

| Candidate architecture | Security responsibility | Decision |
| --- | --- | --- |
| Wayvex product with an unmodified standards TLS library | Library owns the full TLS handshake, transcript, record protection, certificate and signature checks. Wayvex enforces the additional identity and lifecycle contract. | Lowest maintenance exposure if the Owner permits this boundary and a supported API proves S0.2. No qualifying option established by the [screen](provider-boundary.md). |
| Independently authored Wayvex TLS 1.3 client over reviewed primitives and PKIX | Wayvex also owns negotiation, transcript consistency, message ordering, record state, key lifecycle, alerts, closure, conformance and security response. | Separate program on hold. Consider only for an independent standards requirement with sustained staffing. Rewriting TLS cannot reconcile incompatible identities. |

For scale, [rustls 0.23.49](https://github.com/rustls/rustls/blob/b2228364e2f5165f81be82d9d1e8f871a22cf190/rustls/Cargo.toml)
offers Apache-2.0 OR ISC OR MIT. Its [root-store builder](https://github.com/rustls/rustls/blob/b2228364e2f5165f81be82d9d1e8f871a22cf190/rustls/src/client/builder.rs#L40-L67)
omits revocation checking. Its [verifier](https://github.com/rustls/rustls/blob/b2228364e2f5165f81be82d9d1e8f871a22cf190/rustls/src/webpki/server_verifier.rs#L222-L301)
distinguishes path, name and handshake signature checks. A package name,
default feature set or successful handshake alone establishes none of
the required deployment evidence.

## S0.2 · Requirements and design parameters

These local parameters refine the Alpha matrix. X means direct effect.
0 means no direct effect. A dependency through another parameter is
indirect. A row describes a requirement, never a completed test.

| Requirement | D1 | D2 | D3 | D4 | D5 | D6 |
| --- | --- | --- | --- | --- | --- | --- |
| R1 Pin one authorized generation, route, run and lease | X | 0 | 0 | 0 | X | 0 |
| R2 Verify expected service against explicit trust, time and status | X | X | X | 0 | 0 | 0 |
| R3 Require both identity decisions on one live session | X | X | X | X | X | 0 |
| R4 Prevent premature output, fallback, replay and retry | X | 0 | X | X | X | 0 |
| R5 Cancel at deadlines, dispose once and retain failure priority | 0 | 0 | X | X | X | X |
| R6 Bound observations and disclose no private material | X | X | X | X | X | X |

- **D1 · Immutable intent.** Capture one validated policy decision and
  both expected identities (service and additional peer) from authorized
  inputs before admission.
  Bind [generation lineage and allocation identity](generations.md),
  run, route and endpoint ownership. Never derive the reference identity
  from the presented certificate, connection address or a later policy.
  Denial precedes identity resolution and connection.
- **D2 · Trust policy.** Pin the reviewed anchor set, service identifier
  type, purpose, algorithm policy and offline status snapshot to that
  intent. Validate path, constraints, signatures, validity and typed
  subject alternative name. No common-name fallback or ambient roots.
  Require trusted UTC for certificate and status validity, independent
  of monotonic elapsed time. The harness must supply separate UTC and
  elapsed-time inputs with independent validity signals. S1 would model
  both synthetically. Reject unavailable, rolled-back or unreliable UTC,
  missing, stale, unknown, revoked or conflicting status for any
  non-anchor certificate. Require authorized, current signed status
  covering each issuer and certificate. No implicit network retrieval.
  Anchor removal is a trust-policy event. Recheck authorization before
  output. On withdrawal or expiry invalidate pending and active grants
  immediately, suppress further output and cancel affected work without
  drain. This also applies during an existing drain. Never reset grace.
- **D3 · Secure channel.** One isolated attempt per admitted session.
  Complete strict TLS checks including proof of key possession and handshake integrity.
  No early data, session reuse, resumption, retry, downgrade, fallback,
  exported secrets or record rewriting. Unsupported requirements block
  the profile. Preserve the [strict parsing baseline](provider-boundary.md).
- **D4 · Authorization.** Only the owner of that live channel can consume
  the combined verification result, once. Bind it to D1, D2 and the
  specific lease and session. Never accept a detached success flag.
  Before both checks, queue and emit zero VLESS or application bytes.
  Handshake traffic is distinct. Withhold downstream payload until the
  separately reviewed response condition holds.
- **D5 · Supervisor.** Use [lease accounting](offline-leases.md) for
  capacity and elapsed time. Retain explicit ownership of every external
  resource through cleanup. [Fixture rules](fixture-input.md) govern
  startup order, cancellation, completion and failure precedence.
- **D6 · Results.** Only fixed reason categories and saturating counters.
  Preserve the largest applicable failure across the run. Suppress raw
  errors, identifiers, certificates, peer output, payload and secret
  material, including provider diagnostics. Existing CLI exits stay intact.

## S0.3 · Transitions and failure model

An admitted session starts pending. Only a timely, complete D4 decision
can activate it. New generations govern future runs. Retaining an old
reader cannot confer permission on another run. Check validity again
before use. Explicit withdrawal, lost ownership, expiry or cancellation
invalidates affected outstanding results. Reject delayed, swapped or
duplicate results without touching a different session.

Apply time and stop state before new work. Equality expires. Reserve
one of 32 slots before work, with no queue. Allow five seconds total
from reservation through authentication. Reset the 30-second active
idle budget only for positive application writes to the opposite side. Preserve the
16 KiB per-direction payload limit. Bound handshake input, path work,
provider allocations and diagnostic volume separately before admission
to implementation review.

The first explicit stop or 60-second ceiling closes admission and cancels
pending work. Only already authorized work may drain within the original
deadlines and one two-second grace period. Startup failure also stops the
run. Ownership loss aborts immediately, even during drain. On any terminal
outcome invalidate output authority and enter cleanup. Record independent
cleanup failure even after another failure. Grace expiry cannot manufacture
a release. Require observed disposal before releasing each lease exactly
once. A dropped handle or zero counter alone cannot prove cleanup.

## S0.4 · Standards applicability

Use the RFC Editor records and verified corrections. Reconcile each
applicable mandatory requirement against the exact implementation and
feature set before claiming compliance. Distinguish a restrictive local
profile from a requirement imposed by a standard.

| Source | Applicability and evidence to require |
| --- | --- |
| [9846](https://www.rfc-editor.org/info/rfc9846/) supersedes [8446](https://www.rfc-editor.org/info/rfc8446/) | TLS 1.3 client baseline. Map sections 4–6 and 9, including mandatory capabilities, state transitions, alerts and closure. Reconcile any conflict with the no-retry profile before selection. Earlier 8446 links are historical. |
| [9325](https://www.rfc-editor.org/info/rfc9325/) and [9525](https://www.rfc-editor.org/info/rfc9525/) | Apply current secure-use guidance and service identity rules for the chosen identifier. Document scoped exclusions and verify mismatched identities fail. |
| [5280](https://www.rfc-editor.org/info/rfc5280/) and [6818](https://www.rfc-editor.org/info/rfc6818/) | Path validation, critical extensions, purpose, constraints, trust anchors and CRL processing. Self-signing alone confers no trust. |
| [9549](https://www.rfc-editor.org/info/rfc9549/) replaces [8399](https://www.rfc-editor.org/info/rfc8399/) | Apply updated internationalized name rules where names or constraints occur. Freeze supported representations and reject unsupported identity forms. |
| [9598](https://www.rfc-editor.org/info/rfc9598/) replaces [8398](https://www.rfc-editor.org/info/rfc8398/) | Internationalized mailbox identities are outside the service profile. Retain applicable certificate parsing and constraint checks. |
| [9608](https://www.rfc-editor.org/info/rfc9608/) | A declaration that revocation information is unavailable cannot satisfy D2. Reject such paths under this profile. |
| [9618](https://www.rfc-editor.org/info/rfc9618/) | Require equivalent bounded policy validation and evidence against pathological growth where certificate policies are processed. |
| [9925](https://www.rfc-editor.org/info/rfc9925/) | Unsigned placeholders cannot satisfy any required signature. Explicit anchor trust remains separate from path signatures. |
| [10007](https://www.rfc-editor.org/info/rfc10007/) | When using CRLs require the issuer key usage extension and cRLSign bit. Test rejection for missing extension and missing bit independently. |

**Errata review queue.** Recheck [RFC Editor status](https://www.rfc-editor.org/series/rfc-errata/)
at qualification. For 5280, map EIDs 5802/6414 to usage, 5938 to name
binding and 9259 to terminal extension failure. Review 3579/7658/7661
for notation, wording and references. Track 6818 EID 9264 and 9549 EID 9230 for
corrected references and examples. The 9846 EID 9040 server-side
negotiation correction does not authorize client fallback. This is
a partial inventory. Record IDs, status, affected clauses, applicability
and regression evidence per version. Investigate unresolved security
ambiguities before approval. Do not treat reported or held changes as
verified corrections.

## S0.5 · Threats and future acceptance

| Case | Threat and required observation | Earliest stage |
| --- | --- | --- |
| T1 · R1/R3 | Mix runs, generations, identities and slots. A stale result, replay or rejected policy grants zero authority. | S1 synthetic model |
| T2 · R3/R4 | Independently vary both decisions, ordering and cancellation. Either missing or negative result gives zero queued and emitted product bytes. Withdraw trust or expire status during active work and drain. No further output or second attempt. | S1 model, repeat at S2 |
| T3 · R5/R6 | Saturate capacity, jump across each deadline, interleave stop and cleanup errors. Verify bounded counters, terminal priority, no double release and no private diagnostics. | S1 model, repeat at S3 |
| T4 · R2/R3 | Test wrong issuer, name, purpose, signature, constraints, status, time and unrecognized critical extensions. Require strict rejection and no downgrade. | S2 isolated standards tests |
| T5 · R2–R6 | Exercise fragmented, truncated, misordered and oversized inputs. Measure CPU and memory at capacity. Fuzz parsers and state transitions offline. Retain minimized regression cases. | S2 isolated standards tests |
| T6 · R3–R6 | Verify the exact peer and product revisions, duplex equality, half-close, negative outcomes, no leakage and actual disposal. | S3 separately authorized fixture |

For T4–T5 map [8448 examples](https://www.rfc-editor.org/info/rfc8448/)
to the current standard before use. Compare public synthetic cases with
independent conforming implementations under identical trust and time
policies. Resolve differences against standards, never by majority vote.
Require a reviewed test corpus, reproducible seeds, no silent exclusions,
independent security audit and remediation retests. An S1 fake result
cannot satisfy T4–T6.

## S0.6 · Decision gates and costs

| Stage | Condition for reconsideration |
| --- | --- |
| S0 design | Review this matrix, identify contradictions and record the Owner's allowed library boundary. No provider decision follows automatically. |
| S1 offline model | Hold until S0 acceptance, separate scope approval and independent review of the synthetic contract. No real transport, identity material or provider. |
| S2 secure transport | Hold pending A02 evidence of joint identity compatibility, public interface guarantees, resource budgets, staffed maintenance, independent approval and narrow scope amendment. |
| S3 integrated fixture | Hold pending A01 runtime evidence, qualified S2, [reference provenance](reference-archive.md), isolation review and separate owned-loopback authorization. Complete [A03 observations](outbound-fixture.md) here. |
| S4 release | Hold pending integrated review, tested revision and platform, required CI, reproducible build evidence, version and artifact checks, rollback and separate release approval under [A04](../releases.md). |

A03 still lacks a verified source-to-executable binding. Require a trusted
build attestation covering the exact revision, workflow, resolved inputs
and bytes, or an independently reproduced executable. Resolve build label,
runner image, actions, toolchain and modules. Audit cached assets and ZIP
metadata separately. Neither the [archive comparison](reference-archive.md)
nor [local build recheck](build-recheck.md) establishes provenance.

Before S2, name a maintainer, backup and independent security reviewer.
Record each dependency's owner, source revision, digest, license choice,
notices, native and transitive inputs, [MPL-2.0](../../LICENSE) obligations,
support window and audit coverage. Pin the build image, features and
toolchain. Compare two clean builds and review the artifact inventory.
Proposed service levels require daily advisory monitoring, triage within
24 hours and a reviewed critical fix target within 72 hours of an
upstream patch. Block affected or uncertain builds immediately. Escalate
missed targets and keep the path disabled until requalification.

Planning only. S0 analysis and review may take **5–10 person-days**.
A separately scoped S1 may take **10–20 person-days**. For a full
independent TLS client, two experienced engineers for 9–18 months
represent **18–36 engineer-months** of capacity. These estimates exclude
external audit, interoperability and ongoing security coverage. They
promise no delivery date. Budget audit, remediation, fuzz infrastructure
and recurring incident response separately.

Stop a candidate on incompatible identities, unsupported interfaces,
unbounded work, unverifiable inputs, unresolved security findings,
lapsed support or missing owners. Decline an independent TLS program
without a separate standards need and sustained funding. Preserve the
existing offline product and return changes of objective to the Owner.
Reverting this draft alone changes no executable behavior.
