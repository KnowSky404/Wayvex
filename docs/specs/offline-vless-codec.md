# Offline VLESS codec — narrow acceptance contract

Status: proposed; independent review required before implementation. This exception does not satisfy the VLESS + REALITY alpha goal or A02.

## Scope

Implement only a first-party, internal, dependency-free in-memory TCP request header codec with empty flow. Accept a bounded input slice and return typed unverified metadata and the consumed length. Do not transform, inspect, copy, log, or forward payload. Synthetic fixture identifiers are not credentials and decoding an identifier is not authentication.

Before coding, record immutable primary protocol source refs, supported address variants, named format bounds, and ownership/license provenance; author code and fixtures independently, without copying peer material. Unknown or unsupported versions, operations, address encodings or flow fields fail closed. No implicit default, direct route or fallback. No sockets, networking, authentication, REALITY, new dependencies, CLI entries, or changed CLI behavior. No provider binaries, peer execution, real profiles, or credentials.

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
