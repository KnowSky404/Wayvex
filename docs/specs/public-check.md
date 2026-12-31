# Public HTTPS connectivity check

NET-01b revision 2 · C2 / R3 · manual check only

## Decision

The operator requested a public Internet check from the managed
development environment without access to a test server. After independent
review and merge, allow S1–S3 as a narrow exception to the ownership,
non-forwarding fixture and stage order in [P2–P5](network-pilot.md).
This check can establish reachability through the tested path. It cannot
demonstrate control of a remote host, direct access through a platform
proxy, server-side counts, sustained performance or release readiness.
Keep private infrastructure trials on hold. The separate
[daily client contract](daily-client.md) defines personal application
use and one additional managed check S4. On an S4 build, follow its
three-action limit and delegated gateway requirements in place of the
S1 attempt count and S2 numeric adapter. Keep all other controls.
Never combine both test plans on one build.

### S1 · bounded public request

On a trusted isolated development host, use only a single HTTP/1.1
`HEAD /` over verified TLS. No customer data, account, client certificate,
origin credentials, cookies, query, redirects, retries, concurrency,
uploads, stress tests or negative cases against the public service.
Use a 15-second deadline per attempt, cap header input at 64 KiB per
response and discard contents. Never display response headers or bodies.
Stop on timeout, failed verification or unexpected framing. Require a
final 2xx for page success. Report a redirect separately without following it.

Use the host's permitted path. Allow one baseline and one Wayvex attempt
per reviewed build, both on that path. The baseline uses the same final
identity and trust store. Never fall back automatically. No CI, background
jobs, default grants or changes to host routing or security controls.

### S2 · select the path before testing

- **Managed egress.** When the platform supplies an HTTP proxy for HTTPS,
  use it for `https://example.com/` only. Accept only the trusted platform
  endpoint without userinfo, credentials, query, fragment or non-root path.
  Allow the platform to resolve its own proxy name. Delegate only
  `example.com:443` to it. Do not honor bypass variables or client defaults.
  Stop on unsupported configuration, challenge or refusal.
- For that path, use an owned one-shot test adapter on IPv4 loopback.
  It accepts a single connection in the isolated session, takes no target
  from the caller, and opens at most one connection to the platform proxy.
  Send a fixed HTTP CONNECT for `example.com:443`, require a well-formed
  200 response before passing tunnel bytes, then close on completion or
  deadline. No credential forwarding or general relay. The Wayvex grant,
  CONNECT authority and matching Host name only the adapter's loopback
  address and port. The inner TLS SNI, certificate identity and HTTP Host
  remain `example.com`. The platform may terminate TLS with a trusted
  intermediary. Report this path as managed, never as direct.
- **Direct egress.** Only on a host permitting direct connections without
  a managed proxy, use `https://1.1.1.1/` and a public grant for that
  single numeric endpoint on port 443. Verify the IP subject alternative
  name. Do not try this path after a managed failure.

### S3 · containment and evidence

Run the pinned checks and isolated pilot denial and recovery tests before
using a reviewed pilot binary. Test the adapter against an owned fake
platform including refusal, malformed replies and cleanup. Use the
authenticated TLS 1.3 loopback listener with a fresh synthetic credential
and ephemeral listener CA. Require an exact grant and deny-by-default
policy. Verify the public service separately using the platform trust
store. No certificate exceptions. For this smoke check, verified TLS and
status replace the operator file digest. The single fixed request,
short-lived supervised processes, size and time limits replace dedicated
host firewall and bandwidth controls. Keep all other pilot controls.

Stop test children, confirm exit and discard ephemeral materials even on
failure. Record only build and tool digests, path, attempt counts, TLS
outcomes, final HTTP status, byte counts, failure stage and cleanup result.
Keep CONNECT status separate from the final response. No raw traffic,
addresses from results or secrets in logs. A separate approved scope is
required for any other target or method. Revert the exception to withdraw
this permission. No release or deployment changes.

## Run the managed check manually

These S1–S3 commands target the managed path only. They require a trusted,
isolated Linux host, Python 3.11 or newer, cryptography, the platform
trust store and an operator-verified `HTTPS_PROXY` (HTTP, no credentials).
Do not set this variable to an arbitrary server. Use the exact reviewed
pilot executable and source checkout. Stop if the environment or binary
differs from the reviewed inputs.

First complete [pilot acceptance](../../proxy/README.md#experimental-tcp-pilot)
including the long test. From the repository root, check the adapter and
client against isolated synthetic peers. Neither test below uses an
external network.

```sh
pilot=proxy/target/pilot/debug/wayvex
python3 -B proxy/test_managed_check.py
python3 -B proxy/test_public_check.py "$pilot" -f
```

After confirming S1–S3, run the baseline once.

```sh
python3 -B proxy/public_check.py "$pilot" --managed-baseline
```

Only after baseline success, run the pilot once as a separate action.

```sh
python3 -B proxy/public_check.py "$pilot" --managed-wayvex
```

Compare the binary and script digests in that order. Require verified
TLS, final 2xx, successful cleanup and exit 0 for each command. A failed
check exits nonzero. Stop and inspect the reported stage. Do not retry
on that build. The credential and listener certificate are ephemeral.
The test adapter connects to the platform, so Wayvex itself needs only
the one loopback grant. No general-purpose forwarding service remains.

## Check both real curl paths manually

The separate [S4 qualification](daily-client.md#s4--real-managed-client-check)
requires a prior successful S1–S3 trial on its own build. Use the
independently reviewed and merged S4 tool with a fresh verified pilot
build, a trusted managed environment, Python 3.11+, cryptography, TLS 1.3,
Linux pidfds, child subreaping, `/usr/bin/curl` with HTTPS proxy and
SOCKS5h support and `/usr/bin/strace` with `--kill-on-exit`. Run the full
isolated checks on the exact build including the long test. Keep the same
binaries, source, Python interpreter, platform and trust across all actions.
Confirm the host-supplied HTTP proxy for HTTPS is authorized and needs no
credentials. Never replace it with a third-party proxy.

These steps are local. The test suite uses only synthetic TLS and an
owned fake platform. The digest action selects the explicitly installed
`/etc/ssl/certs/ca-certificates.crt` and the managed interpreter's
preloaded platform roots. Check that both are trusted. The tool orders
the DER certificates and serializes them as one PEM bundle. It checks
the chosen digest before an attempt, checks the loaded baseline trust
set and requires the same bytes in the curl profile.

```sh
pilot=proxy/target/pilot/debug/wayvex
python3 -B -W error proxy/test_public_clients.py "$pilot" -f
trust=$(python3 -B proxy/public_clients.py "$pilot" --platform-ca-sha256)
```

Record the attempt count for this build externally. The commands are
separate manual actions and keep no persistent state. Never use the
S1–S3 live commands above on this build. Make only these three
requests in the order shown. After each, require exit 0, one attempt,
verified origin TLS, managed CONNECT 200, a complete final 2xx HEAD,
successful cleanup and matching tool digests. Stop on the first error
or change, including cancellation or redirection. No retries or fallbacks.

1. Run the baseline once.

```sh
python3 -B proxy/public_clients.py "$pilot" --managed-baseline "$trust"
```

2. Only after baseline success, run curl via local HTTPS once.

```sh
python3 -B proxy/public_clients.py "$pilot" --managed-https "$trust"
```

3. Only after HTTPS success, run curl via local SOCKS5h once.

```sh
python3 -B proxy/public_clients.py "$pilot" --managed-socks5h "$trust"
```

Require one listener-only curl connection and verified gateway TLS for
both client actions. HTTPS must verify the listener and SOCKS5h must use
RFC 1929. The one-use gateway receives a distinct credential. It accepts
only the fixed CONNECT before contacting the platform. The managed
platform may terminate TLS and controls DNS and the final address.
This check establishes neither a direct connection nor a VPS exit.

`attempts` counts entries into the managed tunnel operation, including
failures during platform lookup. It cannot measure server-side arrivals.
A missing or unknown result requires investigation. Never paste request
headers, proxy settings, raw traces or temporary files into reports.
On a forced stop, check the owned process groups, discard the private
scratch directory and keep the build out of further trials.
