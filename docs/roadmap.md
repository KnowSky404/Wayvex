# Wayvex product roadmap

Wayvex is an independent, headless Rust routing core. Our first users are
developers testing policies and proxy behavior on a trusted, isolated Linux
host. They need to check a configuration, understand a routing decision and
verify that the proxy honors it.

## Available today

Use the matching guide for your build. Both executables validate and
explain v1 policies offline. Only the proxy at the archive root supports
the extra commands below. Keep all endpoints on owned loopback.

| Build | Proxy capabilities | Guide |
| --- | --- | --- |
| [Alpha.2 public preview](https://github.com/KnowSky404/Wayvex/releases/tag/v0.2.0-alpha.2) | `serve` with optional DNS for explicitly granted `.test` names via an owned, non-forwarding fixture | [Alpha.2 instructions](https://github.com/KnowSky404/Wayvex/blob/v0.2.0-alpha.2/proxy/ALPHA.md) |
| Alpha.3 private build | Adds `check` and `inspect` before startup | [First-use trial](releases.md#automated-first-use) |
| [Alpha.4 public preview](https://github.com/KnowSky404/Wayvex/releases/tag/v0.2.0-alpha.4) | Adds [reload and counters](specs/alpha4-runtime.md) | [Alpha.4 instructions](../proxy/ALPHA.md) |

The unsigned previews are for isolated Linux x86-64 GNU tests. Disable
SIGHUP and SIGUSR1 automation before rolling back from Alpha.4. Restore
both binaries and the matching configuration together only if the older
setup still enforces all required restrictions.
[Alpha.1](https://github.com/KnowSky404/Wayvex/releases/tag/v0.2.0-alpha.1)
introduced HTTP, HTTPS and SOCKS5 proxy support with at most one
upstream. It predates DNS grants.

The current Rust library also supports v2 imports, staged comparisons
and synthetic health replay. These are offline APIs. The proxy still
reads v1 policy files.

## Network development priority

The opt-in [TCP pilot](specs/network-pilot.md) supports direct connections,
[explicit DNS and one HTTPS upstream](specs/pilot-routing.md). Test the
authenticated HTTPS and SOCKS5 TCP listeners with [curl and Git](../proxy/CLIENTS.md)
on owned loopback. The default build stays offline and Alpha stays on loopback.

The [personal client mode](specs/daily-client.md) requires
explicit settings in each application on a trusted private host. One
authorized HTTPS proxy must resolve approved names and enforce final
destinations. Each application must verify the site's TLS identity.

Use [one supervised command](../proxy/CLIENTS.md#run-one-read-only-task)
for an HTTPS HEAD request, a complete file download, a Git HEAD lookup
or a shallow clone. The [Chinese quickstart](../proxy/CLIENTS.zh-CN.md)
covers both listeners, required input files and safe shutdown. These
source-build capabilities do not change the published Alpha archives.

The [S4 manual check](specs/public-check.md#check-both-real-curl-paths-manually)
is restricted to a fixed managed path. The [recorded trial](https://github.com/KnowSky404/Wayvex/pull/167)
completed a verified HTTPS HEAD through each listener with real curl.
It cannot confirm direct egress or a particular VPS exit.
The [two-host contract](specs/two-host.md) prioritizes a direct HTTPS
download through each local listener. Verify a remote exit separately
with an independent destination.
Keep operator infrastructure trials on hold
pending a separate [P5 decision](specs/network-pilot.md#p5--evidence-go-decision-and-rollback)
for each stage, private first. Continue to prioritize HTTPS and SOCKS5 TCP
reliability. Hold new protocols and TUN pending separate scope and review.

## Planned outcomes

The [RC milestone](https://github.com/KnowSky404/Wayvex/milestone/9)
closed after [source compatibility and recovery checks](https://github.com/KnowSky404/Wayvex/issues/76).
[Milestones](https://github.com/KnowSky404/Wayvex/milestones) track
acceptance separately from released versions. The next open item is
[1.0 distribution and maintenance](https://github.com/KnowSky404/Wayvex/issues/77).
Stable publication requires a verified signer, private reporting channel,
security responders and support commitments. See the
[distribution policy](distribution.md) and [security policy](../SECURITY.md).
The roadmap sets no dates and grants no authority to expand network
access, merge changes or publish releases.

| Stage | User outcome | Evidence required to proceed |
| --- | --- | --- |
| Alpha.3 | Check and diagnose a proxy configuration before startup | Complete the [first-use checklist](#alpha3-first-use) |
| Alpha.4 | Replace configuration safely and inspect session state | Invalid replacements preserve the active generation. Revoked grants cannot survive through caches. Test draining and recovery. |
| Alpha.5 | [Hold wider network exposure](specs/alpha5-boundaries.md) | Keep owned loopback only. Require separate review of authentication, DNS, final destinations and recovery before expansion. |
| Alpha.6 | [Replay choices as health changes](specs/alpha6-health.md) | Test stale signals, outages, recovery and bounded failover. |
| Alpha.7 | [Hold UDP and VLESS over REALITY pending evidence](specs/alpha7-proposals.md) | Require a demonstrated need, separate contract, security review and isolated interoperability tests for each. |
| Alpha.8 | [Manage policies from a local Rust client](specs/alpha8-management.md) | Test management access controls, versioned imports, migration and rollback. |
| Beta.1 | [Measure recovery under load](beta1-baseline.md) and [observe first use](beta1-first-use.md) | Load and recovery measured. Owner waived [the human trial](https://github.com/KnowSky404/Wayvex/issues/81) for Beta.1 only (0/3 observed). |
| Beta.2 | [Install and upgrade on tested Linux targets](beta2-platforms.md) | Publish results per platform for clean installation, upgrade and rollback. |
| RC | [Rely on stable interfaces](rc.md) | Freeze compatibility rules, resolve critical audit findings and rehearse recovery. |
| 1.0 | Maintain supported installations | Verify signatures and upgrades, document security response, support periods and deprecation policy. |

TUN and native clients have no scheduled delivery. The deferred
[REALITY proposal](specs/deferred-reality.md) remains subject to the
[security review](specs/secure-transport-s0.md). No protocol is implicitly
approved by a milestone.

## Alpha.3 first use

Follow the [Alpha.3 issues](https://github.com/KnowSky404/Wayvex/milestone/1).

1. **WVX-001/002** Reconcile published guides, roadmap and tracked work.
2. **WVX-003** Validate proxy files with the startup loader without opening
   sockets. Preserve the default CLI and its output.
3. **WVX-004/005** Compare explanations against actual static decisions for
   Direct, a selected outlet and denial. Mark dynamic results unknown.
   Check both output streams for leaked inputs and secrets.
4. **WVX-006** Verify the archive and run the [automated trial](releases.md#automated-first-use).
   Confirm forwarding, diagnose a denial and restore Alpha.2 with its matching
   configuration. Track human completion separately in Beta.1.
5. **WVX-007** Apply the [network safety review](specs/alpha3-safety.md) before broadening access.

## Design dependencies

X indicates direct impact. 0 indicates no direct impact.

| Requirement | Guides and examples | Shared static decisions | Activation and revocation | Release recovery |
| --- | --- | --- | --- | --- |
| Reproduce setup | X | 0 | 0 | 0 |
| Explain before startup | X | X | 0 | 0 |
| Recover from invalid changes | 0 | X | X | 0 |
| Roll back an upgrade | X | 0 | X | X |

Reuse startup decisions to prevent drift. Restart when the listener address, protocol or authentication requirement changes. Prioritize installation fixes if trial
users cannot reach the diagnostic steps.

## After each preview

Review first-use completion, time to diagnose a denial, decision mismatches,
unauthorized connections and rollback results. Use consented, redacted
observations. Pause promotion on unauthorized access, credential exposure
or failed recovery. Provide safe shutdown instructions and repeat the failed
case and full acceptance suite before resuming. Publish migration examples,
replacement options and support deadlines before retiring an interface.
Preserve [release history](releases.md) and checksums.
