# Phase 2 · Offline policy core

Contract P2.3 frozen against main
`298965b8ba038adfb11cb19d1fc99d2ad09c85c53f757a7b7420dfffaa9a15b6`.
B01 introduces a library target in the existing package. This supersedes
the historical single-crate implementation detail for offline policy only.
The [v1 grammar](../../README.md#snapshot-version-1), [health rules](health-snapshots.md)
and [CLI trace contract](policy-observability.md) remain binding.
B02–B06 are planned contracts. Their implementation belongs in later PRs.

## Boundaries and acceptance

No dependencies, services, DNS, live probes, system routing, credentials,
connectors or protocol integration. All inputs are caller-supplied, local
and synthetic. Preserve the private test-only status of the fixture parser
and request codec. Register both under `#[cfg(test)]` in `src/lib.rs`
alongside the private policy modules. Only the registration site changes
for the [fixture prototype](fixture-input.md#offline-prototype). F1–F3
remain binding, including byte parity for the unsupported `fixture`
command. [Deferred A01–A04](deferred-reality.md#ordered-acceptance)
stay open. No provider, workflow, version or release change.

| ID | Owner and writes | Contract and observable check |
| --- | --- | --- |
| B01.1 | Core lead · `src/lib.rs`, `src/policy.rs` | Expose only validated queries and immutable results. An external Rust test evaluates several targets against one snapshot and checks the recorded trace. |
| B01.2 | CLI lead · `src/main.rs` | Keep arguments, file limits, decoding, output and status in the binary. Compare raw stdout, stderr and exit status against the pinned v1 executable for success, errors 2/3, rejection and unavailable 4. Retain existing goldens. |
| B01.3 | API tests · `tests/core.rs` | Verify invalid grammar, invalid graph and unusable default fail before decisions. Check redaction and explicit legacy compatibility. |
| B01.4 | Integration lead · `AGENTS.md`, this spec, fixture registration note, README | Check the pinned frozen suite, release preflight and exact merge tree. Require independent code and security reviews. Roll back B01 as a unit before dependent merges. |

### Rust interface

- `Document::parse(&str)` owns parsed v1 data. Parsing alone cannot establish
  graph validity. `document.snapshot()` validates the entire graph and captures
  one immutable view at the header time. Both return `Result<_, String>`.
  The default failure is `invalid configuration`. For the CLI,
  `Document::parse_with_errors(input, ErrorMode)` selects `Redacted`,
  `Header` (field and line only) or `Legacy` (may echo input). The selected
  mode also applies to snapshot construction. Never log legacy errors as safe.
- `Target::parse(kind, value)` validates a host or IP before evaluation.
  `Snapshot<'_>` borrows the document and exposes `rule_count()`,
  `group_count()` and `explain(&Target)`. A `Decision<'_>` borrows the snapshot.
  Read `rule()`, `group()`, `candidate()`, `action()` and `reason()`. Match
  `Action::{Direct, Reject, Route, Unavailable}` descriptively. A missing rule
  means default. A matched unavailable group never falls through.
- `decision.trace()` lazily yields depth, public ID and `Visit` (group or
  candidate with selected flag and reason) from the same recorded choices.
  Consumers must bound traversal of shared subgraphs. The CLI retains its
  64-event and 64-byte ID limits. No caller can construct graph internals
  or mutate a selected decision. The library does no I/O or clock reads.

## Independent work after B01

Branch B02–B04 from the accepted B01 merge in separate worktrees. Each
owner writes only their module and colocated tests. The integration lead
alone edits shared declarations, graph, CLI, fixtures and public exports.
Register private modules in isolated integration checkouts for testing.
Merge serially against fresh main and rerun affected checks. A contract
change pauses dependents until a reviewed revision and retest.

| Batch | Owner · module | Input, result and deterministic checks |
| --- | --- | --- |
| B02 | Matching · `src/matcher.rs` | Compile a typed suffix or CIDR from text, match a validated host or IP to a boolean. A suffix includes its apex and whole subdomain labels, ASCII case insensitive, never a partial label. Validate with v1 host limits. Require canonical network bits and decimal prefix lengths 0–32 or 0–128. Reject family mixing and host bits. Test both boundaries, overlaps, nonmatches and declaration-order precedence. |
| B03 | Selection · `src/strategy.rs` | Given ordered members, availability, optional explicit member ID and supplied integer latency in milliseconds, return the winning index or unavailable and the examined evidence. Explicit selection requires a declared member and never falls through on failure. Minimum latency considers available members with a supplied value, allows zero, breaks ties by declaration order and returns unavailable if none qualify. No sampling. Preserve v1 first-available groups. |
| B04 | Diagnostics · `src/lint.rs` | Consume ordered declarations with source locations before map construction. Return stable code, line, field and optional related line in source order with code as tie-breaker. Reject duplicate IDs and missing references. Warn on provable first-match shadowing and groups unreachable from rule/default roots. Use structural evidence only. Never echo values. Test invalid references and overlapping rules without changing v1 error precedence. |

B04 can develop against synthetic coverage facts. Connect B02 coverage
and B03 membership in lead-owned integration. B02–B04 must leave the v1
configuration grammar untouched. New syntax enters through B05 only.

### Module interfaces for parallel work

Use crate-private items. Keep the public B01 types opaque. Each owner
defines their own input and output types, without importing another B02–B04 module.
The lead supplies adapters when integrating. These names reserve interfaces
only and do not introduce B01 implementation stubs.

- B02 owns `Matcher::suffix(&str)` and `Matcher::cidr(&str)` returning
  `Result<Matcher, MatchError>`, `matches(&self, &Target) -> bool` and
  `covers(&self, &Matcher) -> bool`. Coverage means every target accepted
  by the later matcher is accepted by the earlier one. Use the validated
  B01 target, preserve host/IP separation and return false across families.
- B03 owns `choose(Strategy, &[Member]) -> Result<Selection, SelectionError>`.
  `Member` carries a public ID, availability and `Option<u64>` latency.
  `Strategy` selects an explicit member ID or minimum latency. Return
  `Selection` with an optional winner index and ordered examined indices.
  Reject empty groups and ambiguous explicit IDs. A valid but unavailable
  explicit choice examines only that member. Minimum latency examines all.
- B04 owns `diagnose(&[Declaration], &[Coverage]) -> Vec<Finding>`.
  Declarations retain one-based source lines, kind, ID and typed references.
  A coverage pair identifies an earlier and later rule by declaration
  index. Require proof before reporting shadowing. Each finding carries
  severity, code, line, field and optional related line. Use fixed codes
  `duplicate_id`, `invalid_reference`, `shadowed_rule` and `unreachable_group`.
  Skip dependent warnings when structural errors make the graph ambiguous.

## Integration milestones

1. **B05 · Import owner**, after B02–B04. Dispatch on explicit v1/v2
   version, fully parse and validate a candidate in memory, then replace
   the active configuration atomically. Unknown versions and any errors
   preserve the previous view. Freeze v2 grammar and resource limits in a
   reviewed spec before coding. Recheck v1 byte parity and failed imports.
2. **B06 · Generation owner**, after B05. Stage immutable generations with
   explicit activation. Compare an ordered batch of synthetic scenarios
   against two pinned views using the same input and time per scenario.
   Report decision differences in input order. Test rejected activation,
   consistent reads and recovery without partial state or persistent I/O.

B05 and B06 require separate reviewed interfaces and acceptance fixtures.
No phase 2 result counts as transport interoperability or release approval.
