# Offline policy decision traces

Base for this R2 feature is
`4744264430e77f96d362b024f1fbeaa7595a83b3c5041be7f05ceaa37ba150be`.
Keep the single Rust package independent of Ordo. Use only the supplied v1
snapshot and target. No network I/O, system clock, new health states, input
format changes or changes to policy precedence.

## CLI contract

Append `--trace` to either form of `wayvex explain FILE host NAME` or
`wayvex explain FILE ip ADDRESS`. Keep existing compact decisions byte for
byte as the first stdout line. With the flag, append the ordered evidence
for that decision. For example, with `tests/fixtures/policy.wvx` and
`host office.example --trace` the complete stdout is

```text
rule=office group=preferred candidate=west action=route reason=first-match/fresh-up
trace rule=office source=first-match
trace depth=0 group=preferred
trace depth=1 candidate=absent status=skipped reason=missing
trace depth=1 group=pool
trace depth=2 candidate=old status=skipped reason=stale
trace depth=2 candidate=west status=selected reason=fresh-up
```

- Match once. Use the first matching rule, or `trace rule=- source=default`
  on a miss. A matched but unavailable group still exits 4 and reports its
  first failed leaf in the summary. Never try another rule or the default.
  All other valid decisions exit 0, including explicit rejection.
- Record each group's examined prefix during the existing compilation pass.
  Walk those prefixes depth first, in member order, starting at depth 0.
  Show each encounter with a shared group. Stop a group's prefix at its
  first available member, including ties. Show all members on failure.
  Tracing must never re-evaluate rules, samples or winners.
- A route without a sample is `missing`. Age greater than the maximum is
  `stale` even if down. A fresh negative sample is `down`. Skip these
  candidates. Selected leaves use `fresh-up`, `explicit-direct` or
  `explicit-reject`. An unknown reference or a future sample is invalid.
- Preserve usage (2) and input (3) failures on stderr with empty stdout.
  Validate the full graph before emitting evidence. In trace mode use a
  generic configuration error to avoid repeating untrusted references.
  Print only validated public IDs, structural depth and fixed labels in
  trace lines. Keep secrets out of IDs. Never echo the raw target, path,
  invalid fields or sample contents in the added diagnostics.

## Bounds and acceptance

Emit at most 64 evidence lines including the rule line. If another event
exists or its ID exceeds 64 ASCII bytes, stop before that event and append
one extra line, `trace truncated`. Exactly 64 complete events need no
marker. The existing summary is outside these limits and remains complete.
Use a lazy iterative walk with one cursor per active group. Stop on the
first omitted event, even for a wide group or a shared graph with many
paths. Compact mode does no trace walk. Neither bound affects the decision
or exit status.

Exercise both forms through the CLI. Compare compact output, stream and
status for nested groups, ties, default, unavailability, invalid input,
exact bounds, truncation and a 10,000-node graph. Run the pinned frozen
checks. Main risks are leaking input, changing fail-closed selection and
unbounded expansion. Roll back by reverting the implementation commit.
There is no saved state to migrate. Require CI and remote review before
integration.

## Next stage (design only)

Separate immutable validated topology, ordered rules and static candidate
actions from a per-decision health snapshot keyed by candidate ID. Inject
a monotonic clock with a deterministic test implementation. Capture one
evaluation instant and one immutable sample set for the whole decision,
including its trace. Keep timestamps in one time domain. Validate references,
future samples and default availability before returning a decision. Derive
choices for that snapshot only. Missing, stale and down routes remain
ineligible. Test clock boundaries and successive snapshots against the
same graph, including loss of the last available route. Never reuse a
previous winner or fall through from an unavailable match.
