# Alpha.3 network safety review

A68 revision 1.0 · [WVX-007](https://github.com/KnowSky404/Wayvex/issues/68)

**Decision: retain the owned loopback boundary.** This review grants no
external traffic, public listeners, system routing changes or production use.
Use an isolated Linux host where every local user is trusted. Network
namespaces on a shared host require a separate isolation review. Never
authorize sensitive local services or peers that forward to other systems.

| Boundary | Control | Failure and evidence |
| --- | --- | --- |
| Configuration to process | Trusted files, separate restricted synthetic credentials, exact grants and explicit default or v1 policy | Invalid configuration stops before bind. Check both output streams with sentinel files. Treat even redacted reports as local data. |
| Client to listener | Loopback only. Require auth on supported dedicated listeners if needed. Mixed is unauthenticated. Basic requires HTTPS. SOCKS passwords travel in cleartext. | Reject missing or invalid required credentials before forwarding. Test with the authentication suite. |
| Policy to destination | Exact address or authorized name and port. All pinned or selectable IPs must agree with the name under policy. Unmapped, rejected and unavailable choices stay denied. | Compare inspect with actual forwarding. A denied request must create zero destination connections. Never fall back to another route. |
| Resolver to route | Local DNS defaults off. Use only the owned non-forwarding resolver and preapproved A or AAAA loopback answers for exact .test grants. DNS is unauthenticated. Delegated names require a trusted isolated upstream. | Reject unexpected answers and expired transactions. Exercise invalid replies, cancellation and port separation with the DNS suite. |
| Proxy to upstream | One explicitly selected hop. Validate TLS 1.3 identity against configured roots for HTTPS. CONNECT contents remain opaque. | Fail closed on wrong identity, authentication failure, refused connection or deadline. Never disable certificate checks or retry via Direct. |

## Recovery and future scope

On unauthorized dialing, credential exposure or unexplained routing, stop
the proxy and fixtures, withdraw the grants, discard credentials and
preserve only redacted evidence. Clear explicit client proxy settings.
Return to a verified binary with its matching reviewed configuration on
an isolated host. Keep it stopped if required protection is unavailable.
Repeat the failed scenario, [first-use trial](../releases.md#automated-first-use)
and [acceptance suites](../../proxy/ACCEPTANCE.md) before resuming.

Any broader access needs a separate Owner decision and independent code
and security reviews. Document intended users, exposure, authentication,
resolver trust, destination and redirect restrictions, abuse limits and
revocation. Require negative tests for each boundary, recovery evidence
and an explicit go or hold decision. No milestone confers this authority.
