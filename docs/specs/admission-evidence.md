# Offline admission evidence · E1

Base `05bb8c6db369c5f52110e5bc5df47c5ece3532f0c93726544472d97d98ffd19d`. C2/R2.
This test-only checker audits one synthetic overload and recovery schedule
from [A01.5 and A03.4](outbound-fixture.md) and the
[fixture deadlines and outcome priority](fixture-input.md). A final count
of zero permits alone can hide an early release, duplicate release, extra
worker or late cleanup. Require ordered observations and independent totals.

No runtime, clock, endpoint, context, credential, protocol data, dependency,
CLI or release changes. This checks the consistency of supplied facts only.
No evidence collection, peer execution, proof of instrumentation or gate
closure. A01–A04 remain open. No claim about other schedules.

## Frozen acceptance

- **E1.1** A complete run provides exactly 168 fixed-size events in observed
  order. Nanoseconds from invocation are nondecreasing. Equal timestamps
  preserve slice order. Reject wrong length before traversal, clock reversal,
  unknown attempt numbers, gaps, duplicates or unaccounted activity.
  Use fixed storage and return only a fixed violation category.
- **E1.2** Attempts 1 through 32 each reserve one permit, start one worker
  and make one attempt in that order. Interleaving is allowed. All remain
  pending when 33 is refused and closed at capacity, without a reservation,
  worker or attempt. One of the original 32 then ends with an injected
  transport failure and releases its permit. Only then may 34 reserve,
  start and attempt once. Explicit stop follows while 32 are pending.
  Each remaining worker records one cancellation and releases exactly once
  after its own cleanup. The last event reports quiescence.
- **E1.3** Stop must precede 60 seconds from invocation and each pending
  session's five-second deadline from reservation. The injected failure
  also precedes its own deadline. Stop fixes cancellation for pending work.
  Quiescence must precede two seconds from that stop. Equality expires.
  Use checked elapsed times. Never restart the grace budget.
- **E1.4** Independently observed cumulative counters at refusal and after
  quiescence must agree with the event ledger. Expect one identity lookup
  throughout, 32 then 33 reservations, workers and attempts, zero then 33
  releases, one refusal and peak occupancy 32. No authentication success,
  queued or emitted request/application bytes or other activity. Require
  zero remaining tasks, streams, peers, permits and identity leases.
  The selected exit is 11 (transport failure outranks overload and
  cancellation). Missing, truncated or untrustworthy evidence must fail.
- **E1.5** Run `cargo test --frozen --test admission_evidence`. Accept
  different release orders, equal timestamps and boundary-minus-one.
  Independently mutate events, counters, closure, time and exit status.
  Include a balanced aggregate with the wrong individual release, an
  oversize trace, a late event and an incomplete report. Check the pinned
  suite, offline CLI parity and exact merge candidate before acceptance.

## Ownership and limits

The lead owns this contract and the checker in tests/admission_evidence.rs.
A separate test owner writes tests/admission_evidence/cases.rs. All data
is synthetic. The observer would need separate approval and independent
counter sources, loss detection and isolation review. Keep raw values and
payload out of diagnostics. Remove these tests and this contract together
to roll back. Nothing here authorizes an observer or a peer run.
