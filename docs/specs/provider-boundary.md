# A02 · Can a supported client API carry the required handshake?

**Keep integration blocked.** The public interfaces examined
below leave one specific gap. We found no supported way to supply the
required client session identifier as part of the TLS library's own
ClientHello construction. This finding is limited to these interfaces
and versions. No TLS library, fork or peer has been installed or approved.

## Why this matters

The [XTLS client description at 3bb8619](https://github.com/XTLS/Xray-docs-next/blob/3bb8619a1c4bbd57a9d1f27248f661756231daf1/docs/en/config/transports/reality.md)
identifies both session ID handling and peer certificate verification.
It does not specify a complete interoperable client. For TLS 1.3 the
[ClientHello structure](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.1.2)
places the legacy session ID outside the extension list. The
[handshake transcript](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4.1)
covers the initial ClientHello, including on a HelloRetryRequest path.
The TLS implementation must commit to the same handshake bytes it sends.

## Public interface checks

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
