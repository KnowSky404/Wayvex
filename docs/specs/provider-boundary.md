# A02 · Can a supported client API carry the required handshake?

**Keep integration blocked.** The first screen of upstream rustls and
OpenSSL found no suitable client session ID interface. A wider review
found an in-library finalizer in a separate Rust fork. Its timing and
maintenance risks need an explicit decision. No TLS library, fork or
peer has been installed or approved for Wayvex.

## Why this matters

The [XTLS client description at 3bb8619](https://github.com/XTLS/Xray-docs-next/blob/3bb8619a1c4bbd57a9d1f27248f661756231daf1/docs/en/config/transports/reality.md)
identifies both session ID handling and peer certificate verification.
It does not specify a complete interoperable client. For TLS 1.3 the
[ClientHello structure](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.1.2)
places the legacy session ID outside the extension list. The
[handshake transcript](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4.1)
covers the initial ClientHello, including on a HelloRetryRequest path.
The TLS implementation must commit to the same handshake bytes it sends.

## Initial public interface checks

The rustls API pages below displayed **0.23.49** during review. Their
`latest` links can move. Recheck the version before using the evidence.
OpenSSL references use the **3.5** manual. This is a documentation screen,
with no claim of a tested backend, resolved dependency graph or peer pair.

| Interface | What it controls | Consequence for this client |
| --- | --- | --- |
| rustls [KeyShareSelector](https://docs.rs/rustls/latest/rustls/client/trait.KeyShareSelector.html) | Chooses group positions from a supported list. | No input or result for the session ID. |
| rustls [ClientSessionStore](https://docs.rs/rustls/latest/rustls/client/trait.ClientSessionStore.html) | Stores hints, TLS 1.2 session state and TLS 1.3 tickets. | Resumption state does not supply the required construction interface. Keep resumption disabled. |
| rustls [SecureRandom](https://docs.rs/rustls/latest/rustls/crypto/trait.SecureRandom.html) | Provides secure random bytes across library operations. | The interface has no field identity or transcript context. Never depend on random call order or substitute protocol data for randomness. |
| rustls [ServerCertVerifier](https://docs.rs/rustls/latest/rustls/client/danger/trait.ServerCertVerifier.html) | Assigns certificate and handshake-signature checks to the verifier. | The implementer must validate the certificate and signatures. It cannot control the earlier ClientHello. No permissive verifier. |
| OpenSSL [ClientHello callback](https://docs.openssl.org/3.5/man3/SSL_CTX_set_client_hello_cb/) and [session ID generation](https://docs.openssl.org/3.5/man3/SSL_CTX_set_generate_session_id/) | Both apply to a server. | Neither constructs an outbound client's greeting. |
| OpenSSL [custom extensions](https://docs.openssl.org/3.5/man3/SSL_extension_supported/) and [message callback](https://docs.openssl.org/3.5/man3/SSL_CTX_set_msg_callback/) | Add supported custom extension types or observe protocol messages. | Neither owns the core session ID field during client construction. |

The [earlier exporter and buffering assessment](outbound-fixture.md)
also applies. Require explicit peer authentication before submitting any
VLESS or application data. Reject post-serialization rewriting, secret
extraction, relaxed verification and generic TLS fallback.

## Additional client APIs reviewed on 2026-12-22

These are TLS libraries. None would replace Wayvex's own protocol state
machine or serve as a proxy sidecar. Costs below are engineering judgments.
Licenses describe the named packages only. No candidate has passed A02.

| Candidate | Public interface and limit | Verification and maintenance cost |
| --- | --- | --- |
| [shaped-rustls 0.23.4600](https://docs.rs/crate/shaped-rustls/0.23.4600) · Rust fork | [FinalizesClientHello](https://docs.rs/shaped-rustls/0.23.4600/rustls/client/trait.FinalizesClientHello.html) permits a length-preserving session ID edit inside the library before transcript inclusion or output. [ClientHelloPlan::with_finalizer](https://docs.rs/shaped-rustls/0.23.4600/rustls/client/struct.ClientHelloPlan.html#method.with_finalizer) excludes active TLS 1.3 PSK resumption. | Closest API match. High review cost for certificate behavior, retries, state isolation, failure before output and ongoing fork updates. |
| [GnuTLS 3.8.13](https://www.gnutls.org/manual/html_node/Core-TLS-API.html) · C | `gnutls_session_set_id` accepts a supplied client ID. The documented handshake hooks and certificate callback do not establish a finalization step that keeps the transcript consistent. | High. Requires an audited Rust binding, native builds and proof of TLS 1.3 behavior. [Core library](https://gnutls.org/) LGPL-2.1-or-later, security and bug-fix release on 2026-04-29. |
| [uTLS v1.8.2](https://pkg.go.dev/github.com/refraction-networking/utls@v1.8.2#UConn.BuildHandshakeState) · Go | Exposes client handshake state and [a session ID field](https://pkg.go.dev/github.com/refraction-networking/utls@v1.8.2#PubClientHelloMsg). Rebuilding state depends on the selected mode. Ownership across the Rust boundary and retry behavior still need review. | Highest integration cost. Requires a second runtime, a reviewed in-process boundary and Go security tracking. [BSD-3-Clause](https://github.com/refraction-networking/utls/blob/v1.8.2/LICENSE), [advisory fixed in 1.8.2](https://github.com/refraction-networking/utls/security/advisories/GHSA-rrxv-pmq9-x67r). |

### Rust fork provenance and limits

The [registry index](https://index.crates.io/sh/ap/shaped-rustls) listed one
release on 2026-11-23. The [manifest](https://docs.rs/crate/shaped-rustls/0.23.4600/source/Cargo.toml)
offers Apache-2.0, ISC or MIT. The [package metadata](https://docs.rs/crate/shaped-rustls/0.23.4600/source/.cargo_vcs_info.json)
names revision `474a31b7cb158a681970d048734abc7d7b4d1adc`.
The registry SHA-256 is `bca996193e4d5b1769d8518203ab6b77d3d28599b42779a38778595dc2ab33cf`.
No archive was downloaded or independently hashed.

The [published fork notes](https://docs.rs/crate/shaped-rustls/0.23.4600)
identify rustls 0.23.46 as the base. [Upstream 0.23.49](https://github.com/rustls/rustls/releases/tag/v%2F0.23.49)
has since shipped. The fork requires manual upstream advisory tracking
and rebases. It also ignores an unknown TLS 1.3 certificate-entry extension
where upstream rejects it, even with customization off, and disables the
corresponding conformance test. Require evidence that the chosen build
preserves strict certificate handling and passes negative tests.

The finalizer receives bytes. Neither its signature nor the documented
[construction context](https://docs.rs/shaped-rustls/0.23.4600/rustls/client/struct.ClientHelloContext.html)
establishes access to a per-session authentication context. Require a
supported way to bind verification to the same connection without secret
extraction, including a defined retry or rejection policy.

### Smallest decision

Decide whether to **review a provider-managed finalizer for eligibility**.
The [fork's implementation](https://docs.rs/shaped-rustls/0.23.4600/src/rustls/client/hs.rs.html#1400-1416)
operates on an already encoded message before the provider commits it.
The current prohibition on post-serialization rewriting remains in force.
Any exception requires an explicit, independently reviewed scope decision.
Never edit emitted records, extract secrets or relax peer checks.

If that class of API stays excluded, require a supported construction-time
interface. The broader [rustls customization request](https://github.com/rustls/rustls/issues/1932)
was closed as a duplicate. It supplies no commitment to a narrower API.
Meanwhile, a source and license review of the fork's delta and independent
peer and response-framing evidence can proceed without running a peer.

## Engineering decision and evidence required

Prefer a maintained TLS library with a documented, versioned client
interface. Keep Wayvex responsible for its protocol state and let the
library own the TLS transcript and standard cryptographic operations.
A supported upstream extension could preserve that division. Its
availability depends on upstream acceptance and delivery. A private TLS
fork would transfer
security patching, conformance testing and audit work to Wayvex. No such
fork is proposed for this milestone. Changing the primitive provider
alone would leave the client interface question unanswered.

Reopen the decision when a candidate supplies all of the following.

1. **A02.1** A named API in a pinned release or upstream design accepted
   for evaluation. Show who owns the final ClientHello and peer checks,
   how failure stops output, and how retries are handled or rejected.
   A proposal alone cannot qualify a release.
2. **A02.2** Independent protocol references and test expectations tied
   to a specific reference peer build. Include valid and wrong identities,
   rejected flows and response framing. Separate first-party protocol
   code from the peer and verify that no reference implementation ships.
3. **A02.3** Review exact archives, checksums, features, native and
   transitive inputs, licenses and notices, supported targets, advisory
   response, secret lifetime and memory limits as required by the
   [alpha architecture](alpha-runtime.md). Obtain independent approval
   and a narrow scope amendment before implementation.

Keep the [owned fixture](fixture-input.md) and A03/A04 evidence separate.
A documentation review cannot establish transport interoperability.
