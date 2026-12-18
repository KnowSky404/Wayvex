# Offline VLESS codec — narrow acceptance contract

Status: proposed; independent review required before implementation. This exception does not satisfy the VLESS + REALITY alpha goal or A02.

## Scope

Implement only a first-party, internal, dependency-free in-memory TCP request header codec with empty flow. Accept a bounded input slice and return typed unverified metadata and the consumed length. Do not transform, inspect, copy, log, or forward payload. Synthetic fixture identifiers are not credentials and decoding an identifier is not authentication.

Before coding, record immutable primary protocol source refs, supported address variants, named format bounds, and ownership/license provenance; author code and fixtures independently, without copying peer material. Unknown or unsupported versions, operations, address encodings or flow fields fail closed. No implicit default, direct route or fallback. No sockets, networking, authentication, REALITY, new dependencies, CLI entries, or changed CLI behavior. No provider binaries, peer execution, real profiles, or credentials.

## Frozen wire references and provenance

[XTLS protocol description](https://github.com/XTLS/Xray-docs-next/blob/3bb8619a1c4bbd57a9d1f27248f661756231daf1/docs/en/development/protocols/vless.md#L5-L15) (blob `c41a6aa7c7e671895ec70dad829ace35fb0b3d05`) confirms order and widths; its [repository license](https://github.com/XTLS/Xray-docs-next/blob/3bb8619a1c4bbd57a9d1f27248f661756231daf1/LICENSE) is CC BY-SA 4.0. Xray-core [v25.10.15](https://github.com/XTLS/Xray-core/releases/tag/v25.10.15) resolves to `b69a376aa1b61ad94c9c05b2c2cd263567b8cc23` ([MPL-2.0](https://github.com/XTLS/Xray-core/blob/b69a376aa1b61ad94c9c05b2c2cd263567b8cc23/LICENSE)). Consulted as wire facts only:

| Fact | Immutable file under the Xray-core pin | Blob |
| --- | --- | --- |
| Version and port-first addressing | `proxy/vless/encoding/encoding.go:17–26` | `fe2c6bc8718305f72d24f68c5397841494461e78` |
| Operation codes | `common/protocol/headers.go:11–19` | `9c6573cb331e99eeb49b8a01bb1aacf6c469a40d` |
| Address tags | `common/protocol/payload.go:10–16` | `2f3c7290461db2aa6d37f3b9002dc8666514c2dd` |
| Domain length octet | `common/protocol/address.go:201–218` | `0dcb816517526c241b9d1af5905cfb492713162c` |
| Port byte order | `common/net/port.go:13–17` | `d4a6514c1d5c54f78c2226756c37adfb6713e73f` |
| Empty add-ons | `proxy/vless/encoding/addons.go:29–34` | `77b09861109ef76ccc5da07818cb68d0953831dc` |

No upstream prose, code, tests, binaries, or dependencies are incorporated. Wayvex keeps its existing MPL-2.0 license. Author Rust and synthetic goldens independently from admitted wire facts, not by translating or copying upstream material or by executing a peer. This does not establish interoperability or change A02.

## Admitted fields and limits

- Version 0 only, a fixed 16-byte opaque unverified identifier, mandatory explicit one-octet zero add-ons length, TCP command 1 only, and two-byte big-endian non-zero port. No response frames or implicit add-ons/flow default.
- Destination tag 1 carries four IPv4 octets; tag 2 carries a one-octet length then an ASCII domain; tag 3 carries sixteen IPv6 octets. Local domain policy: 1–253 octets, 1–63 per label, ASCII letters/digits/hyphens, no initial/final label hyphen, no trailing dot. Preserve case; do not resolve. This is narrower than the upstream domain wire field.
- Maximum parsed or produced header is 276 octets (22 fixed + 1 domain length + 253 domain octets); IPv4 and IPv6 consume 26 and 38 octets. Reject slices greater than 4,096 octets before parsing; this is an offline API resource limit, not a wire or runtime limit. Apart from checking total slice length, do not access bytes after the admitted header. Encode header bytes only.
- Private typed fields and checked constructors prevent unsupported version, operation, flow, zero port or invalid domain from entering the encoder. Decode returns unverified metadata and consumed length only. Structured errors may identify a field but contain no input octets, identifier, domain or payload. Metadata must not have an unredacted debug representation.

## FR/DP

FR1 bounded validated decoding; FR2 deterministic serialization of admitted metadata; FR3 independent golden and legacy regression evidence.
DP1 checked cursor and typed metadata; DP2 bounded encoder; DP3 independently derived fixture matrix and existing CLI regression suite.

| FR / DP | DP1 | DP2 | DP3 |
| --- | --- | --- | --- |
| FR1 | X | 0 | 0 |
| FR2 | X | X | 0 |
| FR3 | X | X | X |

X is direct impact; 0 is none. Freeze typed invariants and exact limits before encoder or fixture implementation.

## Acceptance

- OV-01: Independent golden bytes for each admitted address type; check metadata, header byte count, exact encoding and that an appended sentinel payload stays untouched.
- OV-02: Each truncated header prefix and unknown/unsupported version, operation, address or flow, invalid field length, zero port and over-limit input fails with a bounded structured error; verify no panic or credential/payload output.
- OV-03: Inspect checked cursor arithmetic and bounded sizing; review the exact integration head, run frozen build, formatting, Clippy, tests, original CLI goldens/exit codes, and required hosted CI.
- OV-04: No codec pass can claim REALITY, authenticated transport, interoperability or alpha release eligibility. The separately approved A01/A02 contract, authenticated transport, and owned-loopback interoperability remain mandatory for runtime work and normal release acceptance.
