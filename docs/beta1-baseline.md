# Beta.1 · controlled proxy baseline

Revision 1 · [#74](https://github.com/KnowSky404/Wayvex/issues/74) ·
[First-use protocol](beta1-first-use.md)

## B1 · reproducible workload

Use a trusted, isolated Linux x86-64 GNU host with Python 3.11+, procfs,
the pinned Rust toolchain and the approved offline Cargo cache. Reserve
the host for the measurement. Use only owned loopback endpoints. No
external traffic, credentials, packet capture or participant data enter
this test. It runs only on explicit invocation.

```sh
cargo build --release --frozen --manifest-path proxy/Cargo.toml --target-dir proxy/target
for run in 1 2 3
do
  python3 -B proxy/beta1_loopback.py proxy/target/release/wayvex || exit 1
done
```

Repeat with the verified archive's proxy executable. Keep stdout only
from successful runs. Each line identifies the binary by SHA-256.
The two binaries have the same version string. Never identify a build
from that string alone.

Each process establishes one HTTP CONNECT tunnel, then grows to 32.
For each load, warm up five batches and measure 100 batches with a
monotonic clock. Send 64 bytes per tunnel before echoing across the batch.
Validate every return value. Report nearest-rank p50, p95 and p99 in
microseconds for the **whole batch**, including the Python fixture and
scheduling. These are established-tunnel measurements. They exclude setup
and do not predict Internet, TLS or upstream proxy performance.

## B2 · overload and recovery

At 32 active sessions require exactly 64 extra proxy descriptors.
Connection 33 must close with one overflow and no origin dial. Submit a
malformed replacement at capacity. Require rejection at generation 1 and
another complete echo batch. Restore the original file and time from
replacement start through acknowledgement, closure of all original
sessions, reconnection and one verified batch across 32 new tunnels.
Require generation 2, 64 total admissions and return to idle descriptor
count after closing all clients. Stop cleanly. Any failed assertion or
timeout invalidates the run.

Sample only the child process. Linux VmRSS is approximate. VmHWM reports
its high-water mark. Memory can stay allocated after sessions close.
Neither a memory ceiling nor long-term leak freedom follows from this
short test. The 32-session admission cap is a product limit. Recorded
latencies and memory are observations, not service guarantees.

## Results

Linux x86-64 GNU, Debian 13, Python 3.12.14, Rust 1.100.1. The cloud
environment had a four-CPU quota and 16 GiB memory limit. The proxy
shared the host with the Python fixture. Three fresh processes per build,
no other suites running during measurement. Both builds report
`0.2.0-alpha.4`. Beta.1 identifies the validation milestone.

- Archive A is the existing unsigned Alpha.4 trial build from tree
  `a313056ed377d5e1dd98bdf8a6ab448dbfbf5bddcfcc858d0863ddf14e817356`.
  Its proxy SHA-256 is
  `f375ba0f9af378ed5894b96c02b57ad1ef052cbb524611959e666471367ee12e`.
- Source S is the optimized build of
  `d0be4afd3f33b4422bd53d280a167299252414230f759e1d4abf183ed7add40d`.
  Its proxy SHA-256 is
  `2f511b3451e66cb879a565e26e99f0014a864971045e71926809105069ca654c`.

| Run | 1 tunnel p50 / p95 / p99 (µs) | 32 tunnels p50 / p95 / p99 (µs) | Restore 32 (ms) | Idle / loaded / drained RSS (KiB) | Final VmHWM (KiB) |
| --- | --- | --- | --- | --- | --- |
| A1 | 221.1 / 2758.2 / 3244.9 | 518.6 / 4058.2 / 5905.6 | 19.31 | 2324 / 3572 / 3660 | 3660 |
| A2 | 217.5 / 2394.8 / 3195.8 | 610.3 / 4679.2 / 5563.2 | 20.97 | 2324 / 3572 / 3660 | 3660 |
| A3 | 223.7 / 2368.3 / 3656.7 | 517.5 / 4019.7 / 5933.6 | 24.15 | 2328 / 3512 / 3600 | 3600 |
| S1 | 199.5 / 1745.7 / 3004.4 | 938.0 / 4190.1 / 5255.8 | 20.85 | 2208 / 3392 / 3544 | 3544 |
| S2 | 106.2 / 1698.0 / 4141.8 | 688.6 / 4261.3 / 6713.6 | 29.32 | 2364 / 3548 / 3636 | 3636 |
| S3 | 260.6 / 2813.0 / 7924.4 | 949.1 / 4150.2 / 5818.3 | 35.43 | 2356 / 3540 / 3628 | 3628 |

All six runs passed the overload, rejected reload, full recovery and
cleanup checks. Proxy descriptors went from 10 to 74 and back to 10.
The highest observed high-water mark was 3,660 KiB. Batch completion
varied across runs. Host scheduling can affect it. Do not infer a speed ranking.

## Optional recovery checks

Run separately from the seven standard suites and Beta.1 timing runs.
Use the trusted, isolated Linux host from B1 and only owned synthetic
loopback peers. Set `binary` to the freshly built proxy, then repeat with
the verified archive's proxy.

```sh
python3 -B proxy/recovery_loopback.py "$binary" -f
```

This runs both cases. Append one test name after `-f` to run it alone.

- **R1** `Recovery.test_repeated_recovery` runs 128 cycles at the 32-session
  limit with active and pending connections. Check overflow, preservation
  of active tunnels after an invalid reload, revocation, denial and
  recovery. Verify admission and descriptor counts.
- **R2** `Recovery.test_idle_is_per_session` runs 16 periods of 33 seconds
  with 16 active and 16 silent tunnels. Reject a reload at 16 seconds.
  At 24 seconds both sets must remain open. At 33 seconds only silent
  tunnels should have expired. Allow the existing two-second counter
  polling window at each checkpoint. Accept a valid reload and reconnect.

Require exit zero and one JSON line per successful case with the binary
SHA-256, duration, cycles and admissions. Keep these results separate
from the latency table above.

## B3 · trial readiness and outstanding work

The archive and current debug binary each passed the seven existing
[loopback suites](../proxy/ACCEPTANCE.md) (124 tests per build).
The [automated first-use rehearsal](releases.md#automated-first-use)
passed for A and S with the Alpha.3 rollback binary. The manual guide
commands were also rehearsed with the two archives. Verify the unsigned
inputs independently before any trial.

| Local trial archive | SHA-256 |
| --- | --- |
| Alpha.4 | `d67babe3e90a8473ae210563c9f51c930c4550e38a63ac1aca344920db322499` |
| Alpha.3 | `614464a57a4d2881df84ed60f464b82158e268391644299f54227664c9b4fb80` |

The product owner accepted Beta.1 and waived the three-person trial for
this milestone only. [#81](https://github.com/KnowSky404/Wayvex/issues/81)
closed by waiver with **0/3** observed completions. No human data was
collected. First-use usability remains unverified. For future trials,
obtain consent before recording any timings or blockers.
Review setup failures first if participants cannot reach diagnosis.
Pause trials on unexpected access, disclosure or failed recovery, follow
the [safety plan](specs/alpha3-safety.md) and retest before resuming.
No runtime changes require migration. To withdraw this test, stop the
fixture, restore the previous test files and retain the existing safety
and human acceptance requirements.
