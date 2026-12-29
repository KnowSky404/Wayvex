# B05 · Versioned offline imports

P2.3/B05 revision 2 for architecture review against main
`015c6669be9a3af5e95837cce7828f0a034ad78db3a66cea324849e5bc7b3b67`
(tree `cf3ac803a6344d26c8529a42f6b51cd05ec2e00ed83b63ad2d9fc0a015511ae9`).
C2/R2. Requires Emperor and Justice acceptance before implementation.
The existing [offline core](offline-core.md) and v1 CLI remain binding.

## B05.1 · Dispatch and input budget

Add a library entry point for caller-owned synthetic bytes. Leave the v1
Document, CLI, errors, flags, help, optional byte cap, trace and exit codes
unchanged. Even a valid v2 file remains invalid for those v1 entry points.
No dependencies, I/O, clocks, network, protocols or release changes.
Keep both protocol exceptions private to tests. A01–A04 stay open.

1. Reject more than 1,048,576 bytes before decoding or copying. Decode strict
   UTF-8. Count all bytes including whitespace and line endings.
2. Inspect the first nonblank line with v1 `lines` and
   `split_ascii_whitespace` semantics. Require literal `wayvex` and a second
   token. Only literal `1` and `2` dispatch. Anything else in the version
   position is unsupported, including `01`. Never guess, retry or downgrade.
3. Pass the complete original v1 text to redacted `Document::parse`, then
   require `snapshot()` success. Within the new byte envelope accept exactly
   the existing v1 language and decisions. Apply no v2 limits or warnings to v1.
4. For v2 recheck the **entire** original input including leading blank lines.
   Accept ASCII printable bytes, horizontal tabs and LF or CRLF endings only.
   No BOM, lone CR, comments, escaping or continuation. The last line may
   omit its ending. Ignore blank lines. Separate tokens with one or more
   spaces or tabs and allow either at both ends. Count lines from one.

## B05.2 · Exact v2 grammar

The first nonblank line is the single header. Each subsequent nonblank
line is one body declaration. Brackets mean optional and plus means one
or more tokens. All keywords are case sensitive.

```text
wayvex 2 NOW MAX_AGE

candidate ID direct
candidate ID reject
candidate ID route [TIME (up|down) [LATENCY_MS]]
group ID first MEMBER+
group ID explicit SELECTED MEMBER+
group ID latency MEMBER+
rule ID (host|ip|suffix|cidr) TARGET GROUP
default GROUP
```

- NOW, MAX_AGE and TIME are unsigned seconds. Those and LATENCY_MS are
  decimal u64, `0` or a nonzero digit followed by digits. Reject signs,
  overflow and leading zeros. CIDR prefixes retain B02 decimal syntax.
- Every declaration ID and reference uses 1–64 ASCII letters, digits,
  underscores or hyphens excluding lone `-`. IDs share a case-sensitive
  namespace across kinds. Require unique declarations and distinct members
  within each group. SELECTED must equal exactly one listed member.
- Allow forward references. Require exactly one default. Rules and default
  reference groups. Members reference groups or candidates. Latency groups
  accept immediate route candidates only, avoiding inferred subgroup or
  terminal latencies. Reject cycles even in unused or unselected edges.
  Reject unknown kinds, strategies and missing or extra fields.
- Inclusive v2 limits are 16,384 bytes per physical line excluding its
  ending, 4,096 body declarations including default, 1,024 groups, 512
  rules, 256 members per group and 16,384 membership edges total. SELECTED
  is a selector only. Check lengths and counts before growing collections.
  Never truncate. Use iterative whole-graph traversal and one cached choice
  per node. Do not expand all paths in shared subgraphs.

## B05.3 · Decisions

Validate every sample against NOW before subtracting. Reject future samples
even on unused candidates. In order, missing, age above MAX_AGE and fresh down
are unavailable (`missing`, `stale`, `down`). Fresh up gives Route
(`fresh-up`). Direct and Reject remain available terminals
(`explicit-direct`, `explicit-reject`). Retain all supplied observations,
including latency zero or u64::MAX and observations on stale or down routes.

- First takes the first available child, recording the examined prefix.
  On exhaustion record the full range and propagate the first child's
  failure, including a possible absent candidate.
- Explicit uses B03 on the listed children and propagates only the selected
  child's result, even on failure. Latency uses B03 across every member.
  Minimize supplied milliseconds among fresh up routes with measurements,
  keeping the earliest tie. No eligible member gives Unavailable, no
  candidate and reason `no-eligible-latency`. Retain examined ranges
  internally. A selection error rejects import. An enclosing first group
  may continue to its own next member when a child is unavailable.
- Require an available default at import. Exact host and IP reuse validated
  v1 targets. Suffix and CIDR use B02, including apex and label boundaries,
  canonical network bits and family separation. Use one mixed rule order.
  First match always wins even if unavailable. Only a miss selects default.
  Report the root group and propagated leaf result. Never execute an action.

## B05.4 · Diagnostics and proof

Keep a single ordered, immutable typed body with physical source lines.
Borrow B04 declarations before any ID map can discard duplicates. Reject
B04 errors before resolving choices. Independently enforce all remaining
constraints. A clean lint result alone never establishes validity.

For valid v2 input, derive coverage internally from those same typed rules
used for evaluation. Never accept proof data through text or a public API.
For each later rule scan earlier rules in source order until one covers it.
Pass only the earliest witness, with zero-based **body declaration** indices
including non-rules. At most 512 × 511 / 2 = 130,816 pair checks and 511
stored pairs. No unions, path enumeration or quadratic proof matrix.

- Exact over exact uses normalized typed equality. B02 over exact uses
  `matches`. B02 over B02 uses `covers`. Exact over B02 requires equal
  typed singleton sets, meaning a matching /32 or /128 in the same family
  or a matching suffix of length 252 or 253 with no room for `a.`.
  The integration lead adds a crate-private `Matcher::singleton_matches`
  over the validated B02 representation, without reparsing or exporting
  internals. Keep `Matcher::first_match` test-only if unused by mixed rules.
- Only expose `shadowed_rule` and `unreachable_group` after full success.
  All rules including shadowed ones and default are structural roots.
  Follow every membership edge, irrespective of selection or availability.
  Do not infer reachability from observed targets or health.
- Preserve B04 line then code order, stable ties, field, severity and
  related line. At most 1,535 warnings. Bound structural errors by 4,096
  duplicate sites plus 16,384 member and 4,096 rule/default reference sites
  (24,576 findings). These are conservative bounds from the input limits.
  Never echo input, IDs, paths, source or parser messages in diagnostics,
  errors or debug output. Successful decisions expose public IDs explicitly.

## B05.5 · Public API and replacement

Use one new public module `wayvex::import`. All accessors take `&self`.
Keep fields and constructors private except those listed. The following
signatures define the contract. Version has variants V1 and V2.

```text
Imported::parse(bytes: &[u8]) -> Result<Imported, ImportError>
Imported::version() -> Version
Imported::warnings() -> &[Diagnostic]
Imported::view() -> Result<View<'_>, ImportError>
View::explain(target: &wayvex::Target) -> Outcome<'_>
Outcome::rule() -> Option<&str>
Outcome::group() -> &str
Outcome::candidate() -> Option<&str>
Outcome::action() -> wayvex::Action
Outcome::reason() -> &'static str
Store::new(initial: Imported) -> Store
Store::active() -> std::sync::Arc<Imported>
Store::replace(&mut self, bytes: &[u8]) -> Result<(), ImportError>
ImportError::kind() -> ErrorKind
ImportError::diagnostics() -> &[Diagnostic]
Diagnostic::severity() -> Severity
Diagnostic::code() -> &'static str
Diagnostic::field() -> &'static str
Diagnostic::line() -> usize
Diagnostic::related_line() -> Option<usize>
```

Version, Severity and ErrorKind implement Copy, Clone, Eq, PartialEq and
Debug. Severity is Error or Warning. Diagnostic and ImportError implement
Eq, PartialEq and redacted Debug using only the listed fixed fields and
locations. Omit Debug for the store, imported data, views and outcomes.
ErrorKind precedence follows the pipeline.
Check TooLarge, InvalidUtf8, InvalidHeader (missing magic or version),
UnsupportedVersion, then run only the dispatched parser. V1 failure gives
InvalidV1. In v2 precheck every physical line length first (split on LF,
exclude one CR only immediately before LF). Then parse in source order,
stopping at the first failing line. On each line, in order:

1. Validate ASCII and separators. Ignore blank lines. Check body declaration
   count, then recognized group or rule count, before validating fields.
2. Validate keyword, arity and any kind or strategy keyword. An unknown
   strategy gives InvalidSyntax. For a recognized group count the entire
   member tail against per-group and total budgets before validating IDs.
   A malformed 257th member therefore gives LimitExceeded.
3. Validate all remaining tokens including ID syntax, targets and numbers.
   Budget failures give LimitExceeded, all other lexical or grammar failures
   give InvalidSyntax, including a group with no members.

After parsing report InvalidReferences for B04 `duplicate_id` or
`invalid_reference` findings, then InvalidGraph for all remaining semantic
failures including repeated group members, an unlisted selector, invalid
latency member kinds, cycles, future samples or an unusable or missing
default or multiple defaults. Only InvalidReferences carries diagnostics,
all of severity Error. Other failures carry none. Never return partial warnings.

Own the original bytes privately and preserve version-specific data,
order and observations without reserialization. Hold a validated v1
Document or a v2 plan using owned indices. A view borrows its owner.
V1 may recapture the same immutable snapshot at the header time and
propagate redacted failure. V2 borrows validated choices. Outcomes borrow
the view. Rule absence means default. V1 always has a candidate. No
self-referential storage, unsafe code, public graph mutation or v2 trace.

Build and validate a complete temporary Imported and allocate its Arc
before assigning the active Arc once under exclusive mutable access.
On any error preserve pointer identity, decisions and warnings. On
success earlier Arc handles and their views remain usable unchanged.
The store holds only the current Arc. Readers own the cost of any retained
handles. No concurrent writer, persistence or crash recovery guarantee.
B06 staging, activation and scenario comparison require separate review.

## Acceptance and ownership

A complete synthetic fixture for the public API follows.

```text
wayvex 2 100 10
candidate a route 90 up 4
candidate b route 100 up 0
candidate deny reject
group pool latency a b
group safe explicit deny deny
rule broad suffix example pool
rule narrow host test.example safe
default safe
```

At `test.example` expect broad, pool, b, Route and fresh-up. Line 8 warns
about shadowing by line 7. An IP miss returns default safe and Reject.
Changing only the version to 3 rejects replacement and preserves both results.

| ID | Required independent observations |
| --- | --- |
| B05.1 | Compare raw v1 stdout, stderr and status in all 170 baseline cases and existing goldens. Exercise v1 through both APIs including deep graphs, repeated members, legacy errors, v2 rejected by legacy paths, unknown version, malformed UTF-8 and oversized invalid bytes. |
| B05.2 | At and over each bound, spaces/tabs, blank lines, LF/CRLF, final unterminated line, malformed headers and tokens, unknown strategy, malformed 257th member, integer boundaries, forward references, all duplicate and invalid ID positions, missing/extra defaults, wrong kinds, unused cycles and shared DAGs. Check exact byte retention privately. |
| B05.3 | Mixed first-match order, host/IP and family separation, nested explicit failure, first parent behavior, ties, missing latency, down, stale, future, zero, maximum, no eligible route, unusable default and no rule fallback. Check examined ranges. |
| B05.4 | Interleave non-rules. Test earliest witnesses, singleton coverage at suffix lengths 251/252/253 and both full-width prefixes, partial overlap, invalid graph suppression, structural roots and token redaction. Instrument maximum comparisons for disjoint rules and maximum witnesses for equivalent rules. Check bounds and stable ties. |
| B05.5 | As an external Rust caller retain a view across v1 → v2 → v1 replacements. For every error kind assert Arc pointer equality and unchanged decisions and warnings. Verify successful replacement, repeated rejection, then recovery with no partial state. |

The review run uses the isolated 170-case driver payload with SHA-256
`cb688badf06d7b7cbdccdc4fab4cdd2ebd98f4121330336087765e266361ef75`
and reference v1 executable with SHA-256
`107b6faa37b45437cbc8ad51417811d7f51cfb11755b06f96544b11c33b10c1d`.
Run both executables with identical arguments and temporary fixture files
per case. Compare exit status and both streams as bytes. Expected totals
are 24 successes, 6 usage errors, 134 invalid inputs and 6 unavailable.
These digests identify the local run only. Preserve the driver for review
or re-establish and review an equivalent corpus if the local inputs expire.

The reviewed replacement corpus is now in [check_v1.py](../../scripts/check_v1.py).
From the repository root run `python3 -B scripts/check_v1.py REFERENCE CANDIDATE`
with paths to two distinct, trusted local **offline** executables. Use a
known-good v1-compatible build as the reference. The script runs both
programs directly without isolation and reports the first differing case.
Record both build identities with the result. This reproduces the totals
above with synthetic inputs, without claiming the original driver digest.
Keep the Rust goldens and API checks alongside this opt-in comparison.

After acceptance, the integration lead alone owns the spec, README,
`src/lib.rs`, `src/import.rs`, private adapters and any required B02–B04
integration edits. Delegate external acceptance to a separate worktree
owner of `tests/import.rs` against the frozen interface. Resolve contract
changes before dependent edits. Keep B01 public surface and CLI behavior
intact. Use one atomic feature PR from reverified main. Run the pinned
frozen suite, CLI smoke and parity, Python suites, release preflight and
independent local and remote code and security review on the exact
candidate. Roll back as one unit before B06 or reassess dependents first.
No publication or merge authority follows from this specification.
