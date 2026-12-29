# Alpha.6 · replay synthetic health decisions

Revision 1.0 · C2/R2 · base `e8f21bd` · [WVX-010](https://github.com/KnowSky404/Wayvex/issues/71)

Use [generation::replay](../../src/generation/compare.rs) to ask how a
single target would be routed as observations change. The function borrows
one immutable generation. It evaluates policy offline and performs no I/O.
The [Alpha.5 decision](alpha5-boundaries.md) remains in force.

## H1 · bounded input

Supply up to 64 complete frames in nondecreasing unsigned seconds. Equal
times use input order. Omission removes a sample. The generation's imported
samples do not fill gaps. Each frame permits at most 4,096 observations.
Across the replay allow 16,384 observations, 1,048,576 total route ID bytes
and 16,777,216 source bytes times frames. Check budgets before allocation.
An empty replay returns an empty list.

A backward clock, duplicate or unknown route, non-route key, future sample
or v1 latency fails the batch without partial output. Indexed errors use
zero-based frame numbers. Separate calls share no timeline.

## H2 · choices stay inside policy

Use the imported v1 or v2 evaluator once per frame. With maximum age 5,
an ordered pool of A then B and a separate reject default, a matching
request sees these outcomes. Times below are seconds. Each row replaces
the previous row.

| Now | A | B | Result |
| --- | --- | --- | --- |
| 15 | up at 10 | up at 12 | A, exactly at the age limit |
| 16 | up at 10 | up at 12 | B, because A is stale |
| 17 | down at 17 | missing | Unavailable, no retry or fallthrough |
| 18 | up at 18 | up at 18 | A, recovered |

An explicit selection cannot switch to an unselected sibling. Latency
selection requires eligible measurements and preserves declaration order
on ties. A policy decision never triggers an actual connection, health
probe, request replay or update to a running proxy.

## H3 · interpreting the timeline

Each step records its index and time. A present summary carries the matched
rule (if any), group, candidate when available as evidence, action and
reason. Check the action before interpreting the ID. A failed leaf can
appear on an unavailable outcome. Summaries describe the final decision
and do not enumerate every skipped sibling. Use the input frame to inspect
those observations.

An unusable default invalidates the whole view even for a healthy matching
rule. That step has no decision. Never reuse the last winner. Later frames
can recover on their own. The output retains no target or generation handle.

## H4 · acceptance and rollback

Run `cargo test --frozen --test health_replay`, the generation comparisons,
doctests and full workspace checks. The public example exercises a default
that becomes unusable. Tests use only synthetic inputs. Existing CLI and
proxy behavior remain unchanged. To roll back, remove calls to the additive
API and revert the Alpha.6 changes. There is no persisted state to migrate.
