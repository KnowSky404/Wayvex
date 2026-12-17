# Offline health snapshots

This R2 change starts at
`320a4ec38884f4e61036f7b5cdc3532b57bceff74cc7d9a00764349df9f57bea`.
Separate immutable policy validation from health and time. Keep the v1 text
format, CLI arguments, output, exit codes and trace bounds. No changes to the
single-crate boundary. No live inputs, system time, I/O in the policy core,
network activity or persistent state.

## Contract

- Parse static candidate actions, ordered groups, rules, default and maximum
  age separately from the synthetic samples. Validate the whole graph once,
  including unused groups. Retain a dependency-first order for evaluating
  successive snapshots without revalidating edges or caching previous winners.
- A runtime uses one compiled policy. Each evaluation supplies a complete
  health map keyed by route ID and a positive revision. V1 supplies revision
  1. Revisions are internal to that runtime and independent of the file format
  version. A newer revision replaces the whole map. Omission means missing.
  Reject unknown and non-route keys, older revisions and changes under an
  existing revision. Identical revisions may be evaluated again as time advances.
- Read the injected clock once per capture, in the same unsigned seconds as
  the samples. For v1 the clock returns the header's NOW. Allow equal times,
  reject backward time and future samples before subtracting. A sample at
  exactly MAX_AGE is fresh. Staleness takes precedence over down.
- Recompute availability and every examined prefix for this view only.
  An unusable default makes the whole evaluation fail, even with a matching
  healthy rule. A valid health update that makes the default unavailable
  still advances the timeline. Never fall back to a previous revision.
  A matched but unavailable group reports its first failed leaf and exits 4.
  Only an explicit direct candidate can produce direct routing.
- The decision and its lazy trace share one immutable view. Later captures
  cannot change earlier evidence. New runtime errors use fixed diagnostics
  without raw input. Existing v1 parse errors retain their line numbers.

## Acceptance and rollback

Exercise a single compiled graph across ties, aging, failure, recovery,
sample removal, version and time regressions, and loss of the default.
Check that a changing test clock is read once and that old decisions and
traces remain consistent. Compare the compact and traced CLI to the merged
binary, including invalid snapshots and unavailable routes. Run the pinned
frozen checks and retain the large graph regression. Risks include stale
winners, mixed revisions and age underflow. Revert the implementation to
roll back. No migration is needed. Require remote review and CI before
integration.
