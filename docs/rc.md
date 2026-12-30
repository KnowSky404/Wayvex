# RC compatibility and recovery

[WVX-015](https://github.com/KnowSky404/Wayvex/issues/76) · revision 3 · source baseline `b503d29`

Freeze these behaviors for the isolated Linux x86-64 GNU preview.
The baseline still reports `0.2.0-alpha.4`. RC names a qualification
milestone. The [published Alpha.2](https://github.com/KnowSky404/Wayvex/releases/tag/v0.2.0-alpha.2) lacks newer commands.

## Compatibility contract

| Consumer | Preserve | Verification |
| --- | --- | --- |
| Offline CLI in both binaries | [v1 syntax, decisions, trace and limits](../README.md#try-an-offline-decision), stdout and stderr separation, exits 0/2/3/4. Intentional rejection is a decision. | Run the same cli, cli_policy and cli_trace suites in both workspaces. |
| Proxy operator | [proxy 1](../proxy/README.md#build-and-run), explicit grants, v1 policy intersection and default-off local DNS. Invalid input fails before bind. | Run [proxy verification](../proxy/README.md#verification) and [acceptance](../proxy/ACCEPTANCE.md). |
| Alpha.3 tools | [check](specs/alpha3-check.md) and [inspect](specs/alpha3-inspect.md) load without sockets. Preserve report order, redacted errors and exits 0/2/3. Static decisions give no guarantee of a live route. | Proxy check and inspect tests cover both output streams. |
| Alpha.4 supervisors | [Readiness, reload and counter formats](specs/alpha4-runtime.md). A failed reload retains the active generation. Restart for listener address, protocol or authentication requirement changes. | Run reload_loopback and the opt-in shutdown test. Disable SIGHUP and SIGUSR1 automation before rollback. |

Keep [v2 import](specs/versioned-import.md), [health replay](specs/alpha6-health.md)
and [local management](specs/alpha8-management.md) as offline Rust APIs.
They introduce no new proxy file syntax. The freeze covers documented
behavior and excludes Rust ABI, private types and undocumented diagnostics.

Treat changes to accepted input, output fields, exit codes, routing or
default permissions as compatibility reviews. For incompatible changes,
retain a versioned reader or command, supply migration and rollback examples
and update the acceptance fixtures before promotion. Never preserve unsafe
access for compatibility. Stop promotion if recovery would restore a
revoked grant.

## Evidence and limits

The Alpha.2 tag and baseline share the same 30 offline CLI tests, support
code and fixtures. To reproduce, run this in each clean source checkout
with its pinned toolchain and locked proxy cache.

```sh
cargo test --frozen --target-dir target --test cli --test cli_policy --test cli_trace
cargo test --frozen --target-dir proxy/target --manifest-path proxy/Cargo.toml
cargo test --frozen --target-dir proxy/target --manifest-path proxy/Cargo.toml --bin wayvex -- --ignored --test-threads=1
```

Use owned loopback for the last command. Compare the shared CLI tests
across revisions. Run the complete [loopback matrix](../proxy/ACCEPTANCE.md)
on the baseline. For a release, [run the shared CLI suites on both packaged
executables](releases.md#test-the-packaged-cli) and repeat the loopback
matrix with the exact packaged proxy.

- [RC1 and RC2](releases.md#recover-from-a-failed-upgrade) passed with
  debug builds from `2691155` (same runtime), `9ae8a7c` and `658aa38`. Both
  adjacent downgrades recovered after a missing policy prevented startup.
  The [archive matrix](beta2-platforms.md) covers normal rollback separately.
- [RC3](https://github.com/KnowSky404/Wayvex/pull/91) checks that cancellation
  during an incomplete SOCKS reply releases no payload. A reset is acceptable
  on cancellation. A timeout still requires HTTP 504 and peer EOF.
- RC4 retains the [network safety controls](specs/alpha3-safety.md) and
  [exposure hold](specs/alpha5-boundaries.md). Keep every peer on owned
  loopback with synthetic inputs. Stop on a critical finding, unexpected
  dial, disclosure or failed recovery. Repeat the affected case and full
  acceptance after remediation.

Independent review of the contracts and regression coverage found no
critical blocker within this scope. It excluded dependency auditing. This
evidence excludes external deployments, package signatures and human
usability. [Distribution and maintenance](https://github.com/KnowSky404/Wayvex/issues/77)
remain separate release gates.

## V1 member storage at 5874664

[PR #150](https://github.com/KnowSky404/Wayvex/pull/150) shares previously
declared candidate names and consecutive identical group members, including
forward references. Each occurrence still participates in the ordered trace.
Nonconsecutive forward references can still incur reference-count overhead.
No configuration migration is needed.

Against `9d7d72e`, a synthetic offline trace with one million repeated
references and a final winner reduced median peak RSS from 49,844 to
18,624 KiB over seven measured runs after warmup. A deep chain stayed
near 44 MiB. With 50,000 distinct candidates the median elapsed time rose
from 70.267 to 71.942 ms. Expect results to vary with input and host.

Both executables in each [Debian build](beta2-platforms.md#alpha4-builds-at-5874664)
matched their public Alpha.2 counterparts on 12,500 offline decision and
input-limit cases and 18,432 declaration-order and diagnostic cases.
These supplemental comparisons covered exit status, stdout and stderr.
They leave the required [170-case v1 comparison](../scripts/check_v1.py)
and release checks in force.
