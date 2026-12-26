# S1 · Synthetic session model

Revision 1.0 · C2/R3 · Base
`0511ca087bb4951b578070fc57b7eee9a2a5de7153316ac988046119332a3bdc`

Scope approved for the [S0](secure-transport-s0.md) T1–T3 offline model
only. A test target uses the existing [generation](generations.md) and
[lease](offline-leases.md) APIs. No product API, configuration, CLI,
dependency or runtime change. All decisions, clocks and disposal claims
are synthetic assertions. They cannot authenticate anything or establish
actual cleanup. S2–S4 and A01–A04 stay on hold.

## Contract and ownership

Lead owns this spec, `tests/session.rs` (registration and internal tests)
and `tests/session/model.rs`. Independent QA owns `tests/session/cases.rs`.
Both children of the integration test root, `model` and `cases`, compile
only in that target. Cases use `super::model::*` and Wayvex's public
APIs. No changes to the library or binary. Freeze and independently
review this contract before coding.

```text
Sample { elapsed: Option<u64>, utc: Option<u64>, trust: Trust }
Trust = Current | Unknown | Stale | Revoked | Conflict | Withdrawn
Role = Service | Peer
Verdict = Pass | Deny | Unknown
Action<'a> = Observe(&'a Proof) | Output | Complete | Cancel
Fault = Intent | Foreign | Untrusted | Rejected | Blocked | Lease(wayvex::lease::Error)

Run::new(owner: &Generations, expected: &Generation, allowed: bool,
         service: u8, peer: u8) -> Result<Run, Fault>
run.admit(id: u64, time: Sample) -> Result<Session, Fault>
session.proof(generation: &Generation, role: Role, observed: u8,
              verdict: Verdict, issued: u64, until: u64) -> Proof
run.apply(session: &Session, action: Action, time: Sample) -> Result<(), Fault>
run.advance(time: Sample) -> Result<(), Fault>
run.stop(reason: wayvex::lease::Stop, time: Sample) -> Result<(), Fault>
run.dispose(session: &Session, clean: bool, elapsed: u64) -> Result<(), Fault>
run.phase(session: &Session) -> Result<wayvex::lease::Phase, Fault>
run.snapshot() -> wayvex::lease::Snapshot
run.outputs() -> u32
```

Use public items within the test module. Enums and Sample are Copy.
Fault implements Debug and Eq with fixed categories. Run, Session, Proof
are opaque, without Debug or Clone. Queries and proof construction are
read-only. All state transitions require exclusive access to the run.
Only counters, phases and fixed faults are observable. No input strings,
real identities, keys, payload buffers, clock reads, workers, callbacks,
authentication algorithms, protocol data or I/O.

## Acceptance

**S1.1 · Immutable intent and ownership (T1).** Reject with Intent unless
the supplied generation is the owner's active allocation at creation,
the synthetic policy decision is allowed and the two expected role
markers are distinct and nonzero. Pin this generation and immutable pair
for the run. A generation change applies to future runs only. A retained
generation alone cannot authorize a new run. No policy evaluation or
routing occurs. A fresh private run allocation, strictly increasing
admission ID and exact live slot bind each handle to one pool lease.
Reject foreign, disposed or reused handles with Foreign before any
mutation, even if time is bad. No caller-provided token grants authority.

**S1.2 · Trusted samples (T2).** Elapsed nanoseconds since invocation
and synthetic UTC seconds are independent, nondecreasing, equality
allowed. None means invalid. For each mutation after handle validation,
settle elapsed pool deadlines first. On absent or decreasing elapsed,
abort at the last valid elapsed time. On absent or decreasing UTC or
trust other than Current, abort at the settled time. Abort uses the
pool's OwnershipLost stop for the whole run, including during drain.
Return Untrusted, perform no requested action and never reopen. The
pool's final exit remains frozen. The pool priority is logical only,
never a fixture diagnostic or cryptographic finding.

With a valid sample expire every still-working grant whose earliest
accepted proof has reached its exclusive UTC limit, including partial
grants. End that session via Fail, leaving the permit held. Check before
any new action including stop. A crossed pool deadline wins over a newly
sampled UTC expiry. UTC changes are observed at samples only. No
conversion or interpolation between the two clocks.

**S1.3 · One decision per role (T1/T2).** Start Pending. Model a single
ordered pair of observations, Service then Peer. A proof carries the
originating run and admission ID, generation allocation, role, observed
marker, verdict and UTC interval. A proof from a different session or
run returns Foreign after settling time, without consuming either
session's decision. For a matching handle require the pinned generation,
next exact role and marker, Pass and `floor <= issued <= utc < until`.
The floor is admission UTC for Service and Service receipt UTC for Peer.
Retain the minimum expiry. Activate via Pool once, only after both pass.
An invalid same-session observation (including duplicate or reordered
proofs, even after activation) returns Rejected and ends that session
via Fail. No retry, transfer, fallback, resumption or early data.
Cleaning is terminal and returns Blocked for every action.

**S1.4 · Authority and disposal (T2/T3).** Output is a synthetic positive
progress event only. Accept exclusively while Active after S1.2, use
pool Progress and increment a saturating output count once. No queue.
Require at least one such event on that session before Complete, a
synthetic completion assertion. Premature Output or Complete returns
Blocked without granting progress. Cancel ends Pending or Active work.
No terminal action releases a permit. Dispose requires only a known
handle and monotonic elapsed time so cleanup remains possible after UTC
or trust loss. It cannot authorize work. Settle elapsed deadlines,
abort on regression as above, require Cleaning, attest disposal via
Release or ReleaseWithError and invalidate the handle exactly once.
Premature disposal returns Lease(InvalidTransition). Preserve pool
errors for admission. Dropping a handle never releases capacity.

**S1.5 · Bounded supervision (T3).** One pool, at most 32 fixed slots,
no history, one pinned generation and no retained proof objects. Caller
holds its handles and observations. Reuse L1 deadlines, explicit stop,
ownership loss, priority and cleanup unchanged. At equality expiry
precedes work. Explicit stop cancels pending sessions. Only still valid
active sessions may progress in drain. Withdrawal cancels immediately.
Neither repeated stops nor late disposal extend grace. A disposal error
and a grace breach count independently. A stopped run cannot admit.

**S1.6 · Verification.** Exercise all verdict pairs and both orders
against independent expectations. Check cross-owner, staged, swapped,
stale, repeated and wrong-role observations, exact expiry and rollback,
active and draining withdrawal, large jumps, ID reuse, 32+1 capacity,
recovery, explicit release and cleanup. Preserve bounded diagnostics,
frozen Rust and Python checks, v1 byte parity, preflight and exact local
review. Revert the four S1 files together to roll back. No model result
qualifies a provider or advances an interoperability or release gate.
