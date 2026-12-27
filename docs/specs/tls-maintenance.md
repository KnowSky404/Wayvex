# A02 · Should Wayvex maintain a rustls fork?

**Wait for a supported API.** Recheck stable releases for the evidence
below. Waiting has no delivery date. A fork limited to one client construction
interface would give Wayvex control of scheduling but leave it responsible
for security fixes and compatibility across upgrades. Neither route
qualifies today. This 2026-12-22 assessment authorizes no fork, provider,
runtime or release. [A01–A04](deferred-reality.md) remain open.

## Decision matrix

| Route | Decision now | Evidence needed to reconsider |
| --- | --- | --- |
| Upstream rustls | Monitor. The [stable API screen](provider-boundary.md) found no suitable construction interface. In [0.24.0-dev.4](https://docs.rs/rustls/0.24.0-dev.4/rustls/client/struct.ClientConfig.html), `kx_selector` still concerns key shares. This preview establishes no delivery commitment. | A supported, versioned client API with the guarantees below, documented failure semantics and conformance results. |
| Minimal delta from upstream | Hold. No funded patch rotation, verified interface or reproducible test baseline is established here. | Owner decision on staffing and budget for a separate design review. Require an independently reviewed scope amendment and A02 approval before implementation. |
| Existing shaped-rustls 0.23.4600 | Exclude. The [parser difference and missing negative case](provider-boundary.md#static-review-of-shaped-rustls-0234600) remain disqualifying. | Reassess only a new pinned candidate satisfying the same gates. No exception for editing serialized messages. |

## Support horizon and cost

The [registry index](https://index.crates.io/ru/st/rustls) lists 14 stable
patches in 2026 through this review (0.23.36–49), including three in
December. [0.23.49](https://github.com/rustls/rustls/releases/tag/v%2F0.23.49)
is the latest stable release reviewed. Its [package metadata](https://docs.rs/crate/rustls/0.23.49/source/.cargo_vcs_info.json)
identifies `b2228364e2f5165f81be82d9d1e8f871a22cf190`.
The [security policy](https://github.com/rustls/rustls/blob/b2228364e2f5165f81be82d9d1e8f871a22cf190/SECURITY.md)
describes fixes for the latest release and limits backports to lines
whose first compatible release is under two years old. Version 0.23.0
dates to 2024-02-29. Recent fixes show activity, with no assured grace
period after a successor ships. Confirm coverage before adoption and
at each upgrade. Budget migration or suspend use if coverage lapses.

Planning assumptions in person-days for one target and one feature set,
using 14 patch events in a 12-month scenario. These are estimates.

| Work | Assumption | Person-days |
| --- | --- | ---: |
| Monitor upstream on either path | 0.25–0.5 per release to screen changes and track API status | 3.5–7 |
| Fork setup, once | 4–8 for provenance and builds, 4–8 for conformance baseline, 2–4 for response rehearsal | 10–20 |
| Additional routine fork work per year | 1–3 per release for rebase, reruns and independent review, plus 0.5–1 per month for advisory checks and readiness | 20–54 |

The fork adds **30–74 person-days in year one** above monitoring. This
excludes interface design and implementation, interoperability, external
audit, on-call coverage, incidents, migrations and extra targets. Clustered
releases can require coverage on consecutive days. Reprice from measured
review and test times before making a delivery commitment.

## Evidence required before relying on either path

- **A02.1 · Ownership.** Wayvex owns admission, protocol state and the
  decision to release application data. The TLS library owns construction,
  the transcript, strict certificate parsing and verification, handshake
  signatures and standard cryptography. Require one consistent handshake
  and explicit authentication of the expected peer on that same session.
  Ordinary TLS success alone cannot authorize a write. No secret export,
  key logging, early data, resumption, record edits or fallback.
- **A02.1 · Failure.** Prove construction failure emits no greeting.
  On wrong identity, unknown certificate-entry extension, invalid signature,
  a retry request, pre-authentication cancellation or handshake timeout,
  require zero VLESS and application bytes queued or sent, one terminal
  outcome and no second attempt. Interleave sessions and reject stale,
  swapped or duplicate results. Verify cleanup and bounded diagnostics
  using counters without logging secrets or wire data.
- **A02.3 · Test baseline.** The [manifest](https://github.com/rustls/rustls/blob/b2228364e2f5165f81be82d9d1e8f871a22cf190/rustls/Cargo.toml)
  excludes `src/testdata` and `tests/**` from the crate. Plan for the full
  pinned source and [upstream tests](https://github.com/rustls/rustls/blob/b2228364e2f5165f81be82d9d1e8f871a22cf190/.github/workflows/build.yml),
  including feature matrices, BoGo and fuzz smoke tests. The [BoGo runner](https://github.com/rustls/rustls/blob/b2228364e2f5165f81be82d9d1e8f871a22cf190/bogo/runme)
  fetches a separate BoringSSL revision. Pin and verify test inputs
  separately for isolated offline runs. Compare upstream and any proposed
  delta with identical inputs and flags, audit [existing exclusions](https://github.com/rustls/rustls/blob/b2228364e2f5165f81be82d9d1e8f871a22cf190/bogo/config.json.in),
  allow no new skips and show results for the negative test rejecting
  unknown certificate-entry extensions.
  These checks cannot establish [peer interoperability](reference-peer.md).
- **A02.3 · Builds and limits.** Cost only `x86_64-unknown-linux-gnu`
  initially. Defaults include logging, TLS 1.2 and native AWS-LC.
  [AWS-LC coverage](https://aws.github.io/aws-lc-rs/platform_support.html)
  includes this target and requires a C/C++ toolchain. No configuration
  is qualified. Review resolved features and pin source, patch and archive
  digests, dependency lock, Rust and native tools, build image and flags.
  Require matching artifact digests across two independent clean builds.
  Set and verify separate provider memory limits under malformed input
  and 32 concurrent sessions. Prove the [shared five-second deadline and
  two-second shutdown budget](fixture-input.md#session-and-shutdown-rules).
- **A02.3 · Distribution.** The manifest offers Apache-2.0, ISC or MIT.
  One option is to retain the full [ISC notice](https://github.com/rustls/rustls/blob/b2228364e2f5165f81be82d9d1e8f871a22cf190/LICENSE-ISC)
  in all copies, including copyright and permission. Keep upstream files
  identifiable. Preserve [MPL-2.0](https://www.mozilla.org/en-US/MPL/2.0/)
  notices and make covered source including changes available to binary
  recipients with retrieval instructions. Review actual native, transitive
  and test asset licenses and notices separately before distribution.

## Who would carry a fork?

The [upstream project](https://github.com/rustls/rustls/blob/b2228364e2f5165f81be82d9d1e8f871a22cf190/README.md)
names founder Joe Birr-Pixton and co-maintainers Dirkjan Ochtman and
Daniel McCarney. A Wayvex fork would need its own named TLS maintainer,
backup, independent security reviewer and private disclosure channel.

The following response targets would need separate funding and approval.

1. Monitor upstream releases, GitHub advisories, CVEs and [RustSec](https://rustsec.org/packages/rustls.html)
   daily for the original package and native and transitive dependencies.
   A renamed fork can escape package matching. Map each advisory to the
   exact upstream base, downstream changes and enabled features.
2. Triage within 24 hours. Block affected or uncertain builds immediately.
   For critical exposure, aim for a reviewed fix within 72 hours of a
   published patch. Keep the path disabled until verification succeeds.
3. Track a distinct fork revision and a minimal reviewed diff per release.
   Reject drift into parser or verification relaxations. Recheck the full
   baseline after each rebase. If coverage fails, disable the path or
   restore only a verified unaffected build. Retire the delta when a
   supported upstream release passes the same tests.
