# A02.2 · Reference peer and response acceptance

**Open.** This static review identifies an external server candidate for
the [owned TCP fixture](fixture-input.md). It grants no permission to
implement a response codec, run a peer or change the [provider gates](provider-boundary.md).

## Evidence checked on 2026-12-22

- XTLS published [Xray-core v26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9)
  on 2026-11-09. GitHub marks the [release commit](https://github.com/XTLS/Xray-core/commit/676eaf66f8f05d4d558ee7a74b4736623d3feeb9)
  `676eaf66f8f05d4d558ee7a74b4736623d3feeb9` verified. The
  [asset list](https://github.com/XTLS/Xray-core/releases/expanded_assets/v26.11.9)
  reports SHA-256 `b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82`
  for `Xray-linux-64.zip`. The signature covers the commit. The digest
  identifies the ZIP. Neither establishes the executable's provenance.
- The [module declaration](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/go.mod#L1-L24)
  and [checksums](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/go.sum#L81-L87)
  pin `github.com/xtls/reality` at `v0.0.0-20261108101329-4bb46b2afd8b`.
  The [release workflow](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/.github/workflows/release.yml#L216-L256)
  also packages cached geographic data. Review bundled assets separately.
- [Xray-core](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/LICENSE) and [REALITY](https://github.com/XTLS/REALITY/blob/4bb46b2afd8b/LICENSE)
  carry MPL-2.0. [XTLS documentation](https://github.com/XTLS/Xray-docs-next/blob/3bb8619a1c4bbd57a9d1f27248f661756231daf1/LICENSE) carries CC BY-SA 4.0.
  Use these as references only. Author Wayvex code and test vectors independently.
  Keep the peer external to Wayvex. Exclude its code, data, binaries and
  dependencies from the product and verify that separation in the build
  graph and artifact inventory. Review all notices before any redistribution.

## Static archive check

The [offline consistency check](reference-archive.md) compares these pins
while keeping the source-to-build evidence requirement open.

The 16,754,078-byte [official ZIP](https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip)
matched the published SHA-256 above. The check capped the download at
24 MiB, allowed at most 32 entries and limited expanded data to 48 MiB
per file and 96 MiB total. All five entries were read as data in memory
with ZIP integrity checks. No entry was installed, loaded as a program
or run. The following SHA-256 values were computed locally.

| Member | Bytes | SHA-256 |
| --- | ---: | --- |
| `xray` | 35,434,620 | `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d` |
| `geosite.dat` | 7,760,982 | `daaae9760ab5e687845817967257a6e9883d42ac9c09f4b774a32bd5cb39b4d7` |
| `geoip.dat` | 2,950,563 | `283119b5c7679d3cc9a750e1b6da693ecfd42e5d5036b57f0c2d0505f76e36f4` |
| `README.md` | 12,750 | `067de2af6dc3cfdd17e64ce8e9d47fd0dd4371570f0aa69938a9d51acd0143b3` |
| `LICENSE` | 16,725 | `1f256ecad192880510e84ad60474eab7589218784b9a50bc7ceee34c2b91f1d5` |

The README and license match the release commit byte for byte. The
`xray` ELF header identifies little-endian x86-64. Its embedded
[Go build information](https://github.com/golang/go/blob/go1.27.3/src/debug/buildinfo/buildinfo.go#L185-L257)
reports Go 1.27.3, Linux/amd64, `GOAMD64=v1`, `CGO_ENABLED=0` and
`github.com/xtls/xray-core/main`. All 44 dependency records, including
REALITY, match the pinned `go.mod` paths and versions and `go.sum`
module hashes. This compares metadata only. The underlying dependencies
and geographic data sources have not been independently audited.

**Source-to-build evidence remains open.** The [workflow](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/.github/workflows/release.yml#L192-L225)
selects Go from `go.mod` with latest-patch checking, derives a build label
from Git and [disables VCS stamping](https://pkg.go.dev/cmd/go@go1.27.3#hdr-Compile_packages_and_dependencies).
The main module reports `(devel)` with no VCS revision. A verified build
attestation binding these bytes to the full source revision and inputs,
or an independently reproduced build, could supply the missing evidence.

## Which response to expect

The [XTLS framing table](https://github.com/XTLS/Xray-docs-next/blob/3bb8619a1c4bbd57a9d1f27248f661756231daf1/docs/en/development/protocols/vless.md#L9-L18)
describes an echoed request version, a one-byte add-ons length, optional
add-ons and data. Its historical prose mentions version 1. For this pin
the [request decoder](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/proxy/vless/encoding/encoding.go#L72-L90)
accepts version 0 and the [response encoder](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/proxy/vless/encoding/encoding.go#L124-L141)
echoes it. The [inbound handler](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/proxy/vless/inbound/inbound.go#L515-L582)
creates empty response add-ons and their [encoder](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/proxy/vless/encoding/addons.go#L15-L35)
writes zero length. For empty-flow TCP expect **two zero octets**.
That prefix alone proves neither peer identity nor delivery. The older
[request-only reference](offline-vless-codec.md) remains unchanged.

The handler buffers that prefix and [defers flushing](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/common/buf/writer.go#L131-L209)
until a later write. A request-driven destination may wait for data.
After strict peer authentication, exercise a client-first exchange without
requiring a standalone response header before the first application write.
Always withhold downstream data until the entire prefix is accepted.

## Required observations for later authorized tests

| ID | Condition | Required observation |
| --- | --- | --- |
| P1 | Correct peer and synthetic identity, effective flow empty | Authenticate before any VLESS or application write. Verify exact nonempty streams both ways, half-close and bounded cleanup under [A03](outbound-fixture.md). |
| P2 | Missing or expired slot, or unsupported local flow | Fail before connecting. Invalid flow gives `invalid_config` before resolution. A missing identity after policy approval gives `identity_unavailable`. |
| P3 | Wrong peer identity or ordinary TLS response | Fail authentication, with zero VLESS or application output, no retry and no fallback. |
| P4 | Authenticated transport with wrong synthetic VLESS identity, or peer requiring Vision | Require independent evidence of peer rejection and zero delivery to the fixture destination. A disconnect alone is inconclusive. |
| P5 | Split after either prefix byte, coalesced data or later data starting with zeroes | Consume exactly two header bytes once. Preserve every following byte in order, exactly once. Header progress alone cannot reset idle time. |
| P6 | Wrong version, any nonzero length, or orderly EOF before both bytes | Fail with `invalid_response` and zero downstream delivery. Reject a disallowed length immediately without buffering its body. No resynchronization. |

The [peer's encoding tests](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/proxy/vless/encoding/encoding_test.go)
cover requests and do not demonstrate these response cases.
Use independently authored synthetic stream cases for malformed responses.
Do not attribute injected cases to the reference server. A valid prefix
alone cannot complete an exchange. Retain [fixture failure precedence](fixture-input.md#stopping-and-failure-precedence)
for transport errors, stalls and cancellation.

## Before any peer run

- Verify the effective flow. [An empty account setting](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/infra/conf/vless.go#L45-L73)
  can inherit a server default. The [inbound checks](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/proxy/vless/inbound/inbound.go#L549-L560)
  reject empty-flow TCP for a Vision-only account. Errors can include
  identifiers. Keep raw peer output out of logs and reports.
- Prove isolation **before peer startup**. The [TCP listener](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/transport/internet/tcp/hub.go#L63-L69)
  starts [auxiliary connections](https://github.com/XTLS/REALITY/blob/4bb46b2afd8b/record_detect.go#L21-L78).
  [Failed authentication](https://github.com/XTLS/Xray-docs-next/blob/3bb8619a1c4bbd57a9d1f27248f661756231daf1/docs/en/config/transports/reality.md#L74-L80)
  may also reach an auxiliary target. Require an exclusively owned,
  distinct loopback target, no DNS or external egress and no VLESS fallback.
  Count auxiliary activity separately from destination delivery.
- Recheck the selected archive and executable against the digests above.
  Verify build provenance, target, dependencies and current advisories.
  Stop on a mismatch or missing evidence. Require separate scope approval, a reviewed
  authentication provider and an isolation plan. Only a subsequent owned
  run tied to the exact peer and Wayvex revisions can demonstrate interoperability.
