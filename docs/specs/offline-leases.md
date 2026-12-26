# Offline lease pool · L1

Base `af3400faab2653b9949b82e1c1c4b23d301b46ead53bfebda98c95c0ad96a489`. C2/R2.
Add a reusable public `wayvex::lease` module for single-owner, bounded
accounting. Adapt the generic subset of [A01 timing and priority](fixture-input.md#stopping-and-failure-precedence).
A lease represents one logical unit of capacity. Callers own all actual
resources and must report progress, completion and disposal truthfully.
No scheduling, clock reads, I/O, policy or protocol integration, worker,
payload, identity, dependency, CLI or gate changes. This cannot prove
real cleanup, completion or interoperability. A01–A04 remain open.

## Frozen interface

All methods below are on `Pool`. Times are caller-supplied `u64`
nanoseconds since invocation. Mutations take `&mut self`. Read methods
take `&self` and neither advance time nor change counters.

```text
new() -> Pool                         // Default equivalent, time zero
admit(id: u64, now: u64) -> Result<Lease, Error>
apply(lease: &Lease, event: Event, now: u64) -> Result<(), Error>
advance(now: u64) -> Result<(), Error>
stop(reason: Stop, now: u64) -> Result<(), Error>
phase(lease: &Lease) -> Result<Phase, Error>
snapshot() -> Snapshot

Error = Clock | InvalidId | UnknownLease | InvalidTransition | Closed | Full
Event = Activate | Progress | Complete | Fail | Cancel | Release | ReleaseWithError
Stop = Explicit | OwnershipLost
Phase = Pending | Active | Cleaning(Outcome)
Outcome = Completed | Cancelled | SetupTimeout | IdleTimeout | Failed
```

Enums and snapshots implement Copy, Debug, Eq. Pool and Lease are opaque,
non-cloneable and omit Debug. Snapshot has these public fields.

- `now: u64`, `stopped_at: Option<u64>`, `held: u8`, `peak: u8`
- Saturating `u32` totals `admitted`, `refused`, `released`, `completed`,
  `cancelled`, `setup_timeouts`, `idle_timeouts`, `failed`, `cleanup_errors`
- `highest: u8` (0 if none), `exit: Option<u8>` (only after stop and zero held)

## Acceptance

**L1.1 · Ownership.** Exactly 32 fixed slots. No queue or history.
Use one private allocation identity per pool shared with its handles
and a strictly increasing, positive caller ID. Reject zero, duplicate
and decreasing IDs with InvalidId. Gaps allowed. Consume even refused
IDs. At u64::MAX no further ID can be admitted. Full increments refused,
records 8 and creates no lease. UnknownLease covers another pool and
a released handle even after slot reuse. Dropping a handle never returns
capacity. Retain handles through cleanup. Each operation is bounded by
32 slots. No allocation per operation or caller data in diagnostics.

**L1.2 · Transitions.** Admit into Pending. Activate once into Active.
Only Active accepts Progress (the caller asserts positive work) or
Complete (caller asserts verified completion). Fail or Cancel is allowed
in either working phase. Terminal events and timeouts enter Cleaning with
one immutable outcome, counted once. Only Cleaning permits Release or
ReleaseWithError, each attesting disposal, the latter additionally
recording an independent cleanup error (16). Never report release while
still holding the resource. Only release frees capacity. Other transitions
return InvalidTransition. No retry, implicit release or resurrection.

**L1.3 · Time.** First reject a foreign or stale lease for apply.
Then reject decreasing time with Clock. These errors have no effects.
All remaining calls settle elapsed deadlines before the requested change,
even on rejection. Equal timestamps keep call order. Admission checks
Closed before InvalidId before Full. Invalid transitions and bad IDs have
no effects beyond elapsed time. Pending expires at 5 seconds from admission,
Active at 30 seconds from activation or last Progress. Expiry wins at
equality. Time jumps through u64::MAX must have the same result as stepping
through every crossed deadline. No overflow.

**L1.4 · Stop.** The first explicit stop or automatic stop at 60 seconds
closes admission and cancels all still pending. Active work may progress
or complete in drain. Earlier explicit stop suppresses the automatic stop.
OwnershipLost records 17 and immediately cancels all working slots even
during drain. Repeated stops never extend the first 2-second grace.
At grace equality with held permits record 16 once and cancel remaining
work. Keep cleaning slots until actual release, including late release.
At coincident deadlines expire individual work first, then stop or grace.
One cleanup_errors increment per grace breach and per ReleaseWithError.
Once stopped and empty, freeze totals and exit. Later monotonic advances
and stops may move now but cannot change that decision.

**L1.5 · Priority.** Record the maximum across retained outcomes,
including cancellation 7, overload 8, idle 9, setup timeout 10, generic
failure 11, automatic stop 15, cleanup error 16 and lost ownership 17.
At quiescence after explicit stop with no completion add 7 to priority
without inventing a cancelled lease. Only explicit stop with completion
and no failures yields 0. These are offline classifications only.
No startup, authentication, framing, stream or byte semantics.

**L1.6 · Checks and ownership.** Lead owns this spec, `src/lease.rs`,
registration in `src/lib.rs`, private saturation checks and an additive
test in `tests/admission_evidence/cases.rs` replaying E1 against the pool.
Keep the independent [E1](admission-evidence.md) checker unchanged. Compare
only shared counts and outcome. Separate QA owns `tests/lease.rs` in an
isolated worktree for L1.1–5 including reuse, invalid operations, boundary
times, jumps, stop during drain and error priority. Require frozen checks,
CLI parity, preflight, independent code and security review. Revert this
module, registration, spec and tests together to roll back.
