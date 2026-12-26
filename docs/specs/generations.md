# B06 · Staged generations and offline comparison

P2.3/B06 r2, C2/R2, for Emperor and Justice review before implementation.
Base `413b9f4974a4152d0d8821a137af1ee084b537ee8d6fa77c4976c71bb298c20b`.
Preserve [P2.3](offline-core.md), [B05 r2](versioned-import.md), v1,
the CLI and both private test exceptions. Synthetic memory inputs only.
No dependencies, I/O, clocks, probes, protocols, CI or release changes.
A01–A04 remain open.

## B06.1 · Generation ownership

Add `wayvex::generation`. Use existing `Imported`, `ImportError`, `Target`
and `Action`. Accessors take &self. Only the input structs have public fields.

```text
Generations::new(initial: Imported) -> Generations
Generations::active() -> Generation
Generations::staged() -> Option<Generation>
Generations::stage(&mut self, active: &Generation, bytes: &[u8]) -> Result<Generation, UpdateError>
Generations::activate(&mut self, active: &Generation, staged: &Generation) -> Result<(), UpdateError>
Generations::discard(&mut self, active: &Generation, staged: &Generation) -> Result<(), UpdateError>
Generation::number() -> u64
Generation::same(other: &Generation) -> bool
Generation::imported() -> &Imported
```

A non-cloneable owner starts at active number 1 with one empty staging
slot. Each Generation is a cloneable immutable Arc handle. Use a fresh
private lineage token per owner, retained in every generation. Compare
allocation identity for same and all compare-and-swap (CAS) checks.
Equal bytes or numbers confer no authority. Keep no history or
predecessor chains. Callers pay for retained handles, which stay readable
after discard, activation or owner drop. Numbers are owner-local and
independent of format version, time and health revisions.

## B06.2 · Exclusive transitions

UpdateError variants below are listed in check order for each operation.

- Always check active identity first (StaleActive). Stage then rejects
  Occupied, checked counter overflow (Exhausted), or failed B05 parsing
  (Invalid(ImportError)). On success assign the next never-reused number
  and bind the new stage to this active identity. Identical bytes still
  create a distinct generation. Active remains unchanged.
- Activate and discard require a populated slot (Empty) and the exact
  staged identity bound to this active (StaleStage). Activate promotes
  that same allocation. Discard keeps active intact. Both clear the slot.
  Neither refunds or increments the counter.
- Finish all fallible work before mutation under exclusive &mut access.
  Every error preserves both identities, counter, data and warnings.
  No automatic activation, lock-free guarantee or persistence. B05 Store
  stays independent. A comparison has no activation side effects.

## B06.3 · Explicit scenario inputs

```text
Observation<'a> { route: &'a str, at: u64, up: bool, latency_ms: Option<u64> }
Scenario<'a> { target: &'a Target, now: u64, observations: &'a [Observation<'a>] }
compare(left: &Generation, right: &Generation, cases: &[Scenario<'_>]) -> Result<Vec<Change>, CompareError>
Change::index() -> usize
Change::before() -> &Summary
Change::after() -> &Summary
Summary::rule() -> Option<&str>
Summary::group() -> &str
Summary::candidate() -> Option<&str>
Summary::action() -> Action
Summary::reason() -> &'static str
```

Pin the supplied handles once for the batch. Allow any same-lineage pair,
including historical, staged or identical handles and mixed versions.
Each scenario explicitly replaces NOW and the complete synthetic sample
map for both sides for that case only. Use the same target and unsigned
seconds. Omission means missing, even when the file contains a sample.
Scenarios are independent and may run in decreasing time order. Never
merge with file health, carry state forward or infer samples from choices.

Keep each side's MAX_AGE, IDs, rule order, group strategies and terminals.
Require every supplied ID to be a route on both sides. Routes exclusive
to one side can only be omitted. Reject any supplied latency if either
side is v1. Never convert grammars, discard unsupported fields or silently
project observations. Both v2 sides accept optional milliseconds including
zero and u64::MAX. Preserve original imported views and warnings.

Prepare each side once from its validated graph or retained source. Reuse
the native evaluators with fresh scenario health. V1 uses a fresh runtime
and revision 1 per case. V2 substitutes typed observations before computing
choices. No text rewriting, repeated coverage proof or path expansion.
Validate both defaults even on a hit. An unavailable match remains a
decision, with no fallback. In a mixed pair with a v2 latency-only
default, omitting latency gives UnusableDefault for an otherwise valid
case. Supplying it on a valid shared route gives UnsupportedLatency first.

## B06.4 · Bounds, failure order and output

Check CompareError conditions in this order.

1. Foreign for different lineages. Limit for any batch budget violation.
   Allow 0–64 cases, 4,096 observations per case, 16,384 total and
   1,048,576 aggregate route-ID bytes counting repetitions. Require case
   count times the sum of both original byte lengths at most 16,777,216.
   Check lengths and sums with checked arithmetic before allocating maps
   or results. Empty same-lineage batches succeed with an empty vector.
2. InvalidPlan for unexpected preparation failure. Then process cases in
   order. For each observation in order reject Duplicate(index), BadRoute(index),
   Future(index) for at above now, then UnsupportedLatency(index). Each
   index is the zero-based case position (usize). After validating its
   observations, reject UnusableDefault(index) if either default fails.
   Any other internal evaluation failure gives InvalidPlan. Return no
   partial results.
3. On success return one owned Change per differing five-field summary in
   input order, with the original zero-based index, left before and right
   after. Compare all fields exactly. Preserve repeated cases and absent
   candidates. Equal outcomes produce no entry. Exclude targets, samples,
   warnings, versions and generation numbers from equality and output.

Both error enums implement Eq, PartialEq and redacted Debug. Only fixed
variants, indices and B05 redacted diagnostics may appear. Omit Debug on
other new types. Only successful summaries expose decision IDs.

## B06.5 · Acceptance and ownership

- Test equal-number foreign handles, stale active and stage, occupied and
  empty slots, invalid import, discard, identical-byte restage, repeated
  activation, retained readers after drop and recovery. Test overflow
  privately. Assert both identities on each failure.
- Use identical v2 policies and IDs except MAX_AGE 10 on the left and 9
  on the right. Use route r with a fresh up file sample at 100, an exact
  hit to a first group containing only r and a separate reject default.
  For now 100 and r up at 90 expect Route versus Unavailable (stale).
  Omit r next and expect both missing. Repeat the first case and require
  changes at indices 0 and 2 only.
- Cover mixed versions, disjoint IDs, latency ties and absence, changed
  reason or ID alone, decreasing times, invalid last case, default loss,
  empty batches and each limit at and above its boundary. Use v1 for
  4,096 valid observations. Verify unchanged original views and guarded
  activation after comparison.
- After approval the lead owns the module, private evaluator adapters,
  exports, spec and README. A separate owner writes tests/generation.rs.
  Require pinned frozen checks, v1 byte parity, B05 regression tests,
  release preflight and independent local and remote code and security
  reviews of the exact candidate. Roll back B06 as one unit.
