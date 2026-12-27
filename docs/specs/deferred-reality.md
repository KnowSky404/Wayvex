# Deferred REALITY architecture

Historical proposal only. [Basic TCP proxy](alpha-runtime.md) supersedes this scope for the first Alpha. S0 and S1 remain available for future work.

Status: review draft; no runtime or release is authorized by this document.
Wayvex baseline: 3d6d11312e2ff52ce594ec3c43018822ccd5bee5febd7b0ef0099f91cb085ae6.
Manifest audit: 274c622dcc3a506d1fc68bd3301c6f2e333af6c0. The initialization, workflow (§6), project profiles and multi-agent standards are byte-identical to those pinned in Wayvex at 7a08e933a59b5ef65061a83779473468bebb269a. The newer Tarot profile is optional account-level guidance, not a repository migration or an automatic remote import. No source version change accompanies governance reconciliation.

| Reviewed standard | Identical Git blob at both revisions |
| --- | --- |
| [Initialization](https://github.com/KnowSky404/Manifest/blob/274c622dcc3a506d1fc68bd3301c6f2e333af6c0/docs/PROJECT_INITIALIZATION.md) | `5043ae6bdc8666ba721870a9c8c9a829341a9415` |
| [Development workflow §6](https://github.com/KnowSky404/Manifest/blob/274c622dcc3a506d1fc68bd3301c6f2e333af6c0/docs/AI_NATIVE_DEVELOPMENT_WORKFLOW.md#6-candidate-and-release-management) | `70d9a74f6139766a08038da08f10ad6db6777ba9` |
| [Project profiles](https://github.com/KnowSky404/Manifest/blob/274c622dcc3a506d1fc68bd3301c6f2e333af6c0/docs/PROJECT_PROFILES.md) | `c7cba57ba6c539dea41572d7df41e39cb3863916` |
| [Multi-agent development](https://github.com/KnowSky404/Manifest/blob/274c622dcc3a506d1fc68bd3301c6f2e333af6c0/docs/MULTI_AGENT_DEVELOPMENT.md) | `9166840fa9eaa190bb13d153ff2282b3034c9064` |

## Boundary

Implement one **outbound, TCP-only, VLESS over REALITY, empty-flow** path in Wayvex against one reviewed reference server release in a controlled loopback fixture. Wayvex implements its own wire parser and serializer, protocol handshake and state transitions, authenticated transport integration, and TCP relay. Xray and sing-box are independent reference peers only; their implementations are neither copied, embedded, shipped alongside Wayvex, nor used as a runtime sidecar. Wayvex does not claim compatibility with every node. A native Wayvex server is a post-alpha roadmap item with its own conformance and security review; it is not excluded from the competitive product direction. Inbound Wayvex server, Vision flow, UDP, reverse proxies, TUN, DNS management, interception, automatic fallback and other protocols are non-goals. REALITY is the authenticated transport; Vision is a separate VLESS flow and is not enabled by selecting REALITY. Explicitly reject any configured non-empty flow in the alpha and document that existing Vision-required profiles need a different, explicitly configured endpoint until supported. Outbound-first permits independent interoperability checks and avoids simultaneous client/server implementation proving only self-compatibility. Existing v1 snapshot commands remain offline, unchanged and independent of Ordo.

## Minimal runtime contract proposed for review

For the first integration fixture, bind only explicit IPv4/IPv6 loopback; use one locally configured fixed synthetic destination, not an exposed general-purpose ingress. The listener is never created by `validate` or `explain`; a separate opt-in runtime command starts it after static validation. Non-loopback binds and other runtime shapes are rejected. Existing project restrictions stay in force until a narrow implementation change is reviewed. Test sockets must be owned by the fixture; no internet target or device routing is required.

Proposed conservative testable limits: at most 32 in-flight sessions, two relay buffers capped at 16 KiB each (at most 1 MiB of application relay payload buffers at the session cap), a 5-second shared connect/handshake deadline, a 30-second inactivity deadline, and a 2-second shutdown grace period. These are initial fixture defaults, not throughput claims or a bound on all provider allocations. Review library and handshake memory separately and adjust only against measured usability and cancellation evidence. Stop accepting on shutdown, cancel pending handshakes, allow bounded drain, then close; a half-close drains the other direction until EOF/deadline. Distinguish invalid config, route rejection, overload, transport/auth failure, idle timeout and shutdown with bounded diagnostics that never print credentials or payload.

## Functional requirements and design parameters

FR1: validate runtime configuration without network side effects; no credentials in trace.
FR2: use the existing immutable policy evaluation; reject or error without opening an outbound connection.
FR3: open only one explicit, authenticated transport and carry the supported VLESS TCP profile.
FR4: deliver duplex traffic and cancel, close or time out within explicit limits without changing routes.
DP1: separate versioned runtime configuration and opaque secret references; preserve v1 grammar.
DP2: bridge the pure policy decision to an explicit outlet or rejection.
DP3: Wayvex-owned VLESS framing and REALITY protocol glue above reviewed TLS and cryptographic primitives.
DP4: small relay with limited buffers, deadlines and explicit ownership of stream lifecycle.

| FR / DP | DP1 | DP2 | DP3 | DP4 |
| --- | --- | --- | --- | --- |
| FR1 | X | 0 | 0 | 0 |
| FR2 | X | X | 0 | 0 |
| FR3 | X | 0 | X | 0 |
| FR4 | X | X | X | X |

X means direct effect, 0 means no direct effect. DP3 consumes validated parameters rather than policy internals. DP4 consumes the resulting decision and authenticated stream, never accesses raw configuration or secrets. Use one crate initially to avoid extra version and packaging surfaces.

## Read-only provider observations

[XTLS/REALITY source](https://github.com/XTLS/REALITY/blob/main/tls.go) identifies that repository as server-side and refers readers to the Xray client implementation; it is not an established drop-in Rust client. [Xray-core](https://github.com/XTLS/Xray-core) is a reference-peer candidate, not an approved library or executable dependency. A02 must document originating protocol references and the exact peer revisions, publicly available conformance evidence, and independently written design and tests. Cite sources with provenance; do not copy or adapt peer implementation code. Verify the license and notices of each proposed library and its distributed dependencies at the pinned revision, including MPL-2.0 compatibility and obligations. Shared protocol names or a top-level license do not establish those obligations. A generic TLS dialer is not evidence of REALITY interoperability. No foreign code has been run, copied or vendored for this draft.

## Ordered acceptance

- A01: agree configuration/error contracts and preserve offline golden CLI output and exit codes. Unit test malformed config, unsupported flows, and ensuring reject never calls the connector.
- A02: separately review candidate standard TLS/crypto primitive libraries for provenance, maintenance, MPL-2.0 compatibility, distribution obligations, pinned releases, secret boundaries, portability and integration testability. Wayvex owns handshake/state and authentication integration; use reviewed primitives and do not implement cryptography from scratch. Do not accept a sidecar or linked peer implementation as a substitute. No dependency or protocol implementation until this review and a narrow repository scope amendment are approved.
- A03: run an owned isolated loopback fixture with a pinned known-compatible reference peer. Positive only when bytes cross, duplex and half-close work, and disconnect/timeouts do not leak tasks; negative credential, peer-identity, truncation, invalid encoding, oversized data and unauthorized output must fail closed. No login to a user's infrastructure, no unowned endpoints, no fallback, and no secrets in fixtures except synthetic ephemeral data; capture summarized checks, not payloads or keys.
- A04: independent protocol/security review; record dependency lock, tested SHA and platform, alpha support limits and migration/rollback. Keep frozen tests, current-head required CI and remote review. A publishable artifact must have matching version metadata and SHA-256 provenance. A possible first candidate is `0.2.0-alpha.1`, not `0.1.0-alpha.1` (which sorts below current source `0.1.0` and fails the local base gate); check remote tags and version precedence first. No tag, signing, publication or deployment during this draft.

C3/R3 program: lead owns this contract, maintain separate write scopes for offline config, transport, relay and read-only acceptance. Parallelize test design and provider/license diligence after contract approval; serialize integration and use the current combined SHA for all release gates.

See the [fixture contract and provider screening](outbound-fixture.md) for the proposed A01 inputs, rejection checks and outstanding A02 evidence.
