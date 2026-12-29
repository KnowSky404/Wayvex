# Alpha.8 · local policy management

Revision 1.0 · C2/R2 · base `ae7e935` · [WVX-012](https://github.com/KnowSky404/Wayvex/issues/73)

An embedding client can preview a replacement, publish it and restore
the previous policy once. See the [API example](../../src/management.rs)
and [runnable migration rehearsal](../../examples/migrate.rs).
The scope is offline Rust policy evaluation. No administrative socket,
proxy signals, file access, credentials or protocol changes.

## M1 · access control

The trusted host owns one non-cloneable `Manager`. Require exclusive
mutable access for every write. Hand readers only `active()` snapshots.
Shared manager access also reveals staged and previous policies. Reserve
it for reviewers. A handle conveys read access to policy decisions and
public IDs. Do not expose these to untrusted clients. Safe Rust ownership
does not authenticate local users or isolate malicious code in the process.

Writers must present the expected active allocation. Activation and discard
also require the exact pending allocation. Equal content or numbers from
another manager cannot authorize changes. Readers keep their original
snapshot until explicitly refreshed, even after a rollback or owner drop.
Stop using obsolete snapshots before relying on a revocation.

## M2 · migrate explicitly

1. Initialize with a complete [v1 or v2 import](versioned-import.md).
   Both creation and staging check the 1 MiB limit and strict UTF-8.
   Unknown versions fail without trying another grammar.
2. Call `stage` against the current generation. Supply the full replacement,
   including for downgrades. The host chooses the target format and checks
   `imported().version()` before approval. No automatic translation occurs.
3. Inspect warnings, review the policy and [compare](generations.md) relevant
   synthetic cases. A finite comparison cannot prove global equivalence.
   If a comparison fails or a change is unexpected, discard the stage.
4. Activate the exact reviewed pair. Publication replaces the sole checkpoint
   with the former active generation. A failed import, stale request or
   occupied slot leaves active, staged and previous handles intact.

## M3 · recover

Review the previous policy for permissions that should stay revoked.
If it is unsafe, stage a corrected policy instead. Otherwise resolve any
pending stage explicitly. Call `rollback` with the current and previous
handles. It checks active identity, slot availability, checkpoint presence
and checkpoint identity in that order. It revalidates the retained input
under a fresh generation number before publication. An old writer cannot
reuse a guard even when the restored bytes match exactly.

Success consumes the checkpoint. A second rollback cannot revive the failed
policy. A missing or mismatched checkpoint, exhausted counter or validation
error leaves the current policy intact. The owner holds at most three
generations between operations. Callers must release unused handles.
Checkpoints do not survive process exit. Retain reviewed source separately
if recovery across restarts is needed.

## M4 · verification and removal

Run `cargo test --frozen --test management`, `cargo test --frozen --doc management`
and the frozen workspace suite. Verify read-only access at compile time,
malformed and oversized input, stale and foreign guards, explicit migration,
one-step recovery and counter exhaustion. To remove this API, stop writers,
retain the approved input and initialize the previous client with a format
it accepts. Revert the additive change. Existing generation and CLI entry
points retain their contracts.
