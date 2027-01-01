# curl and Git with Wayvex

[中文版快速上手指南](CLIENTS.zh-CN.md)

Use [the separate pilot build](README.md#experimental-tcp-pilot) on a trusted,
single-user Linux machine. This guide uses an owned, isolated HTTPS origin
at `origin.test:19443`, an explicit local resolver and the matching
[pilot 2](README.md#resolve-a-single-approved-name) or pilot 3 policy.
Keep any [live trials](../docs/specs/network-pilot.md) separate. Do not
publish a listener, use a real account or change system proxy or CA settings.

## Verify the complete path first

From the repository root, after the [pilot verification](README.md#pilot-verification)
prerequisites, run this independent fixture. It creates its own temporary
keys, ports, DNS records, file and Git repository. No existing proxy,
resolver, Git configuration or checkout is needed by the clients.

```sh
pilot=proxy/target/pilot/debug/wayvex
python3 -B -W error proxy/pilot_clients.py "$pilot" -f
```

Use curl with HTTPS proxy and SOCKS5 support and Git with HTTPS transport
and proxy CA support. Tested with curl 8.14.1 and Git 2.56.1. The suite
uses strace with `--kill-on-exit` for each client and its helpers. Require
all tests to pass. Each client must call only its loopback listener, with
no client-side DNS. The four named routes are HTTPS and SOCKS5h, each
with Direct and with a second, independently authenticated HTTPS proxy.
The origin checks the request and receives no proxy credentials. The
clients check the SHA-256 digest or exact advertised ref and object ID.
The tests also exercise a numeric control, wrong trust roots, unavailability,
same-port recovery and confirmed policy withdrawal and restoration.

For a longer, optional loopback check, run
`python3 -B -W error proxy/pilot_repeat.py "$pilot" -f` from the same shell.
Allow about 12 minutes. Require two passing tests. Each keeps one pilot 4
listener running for 100 curl downloads and 100 Git ref queries through
an isolated HTTPS gateway. It also checks recovery after a quiet interval,
five policy withdrawals, invalid replacements and restoration. Denied
clients must produce no gateway dial. The results cover repeated short
requests on loopback only.

## Connect to your own loopback fixture

In a private directory outside any repository, set `umask 077`. Keep the
directory at mode 0700 and create new client files at mode 0600. Use a
fresh random username and password made of URL-safe letters and digits.
Substitute the same pair as in the listener credential file for the
placeholders below **inside the private files only**. Never put real
values in commands, environment variables, traces or tickets. Use a
different pair at the upstream. Keep two separate PEM trust files for the
local listener and origin. Include the listener IP address in the listener
certificate SAN and the origin DNS name in the origin certificate SAN.

Use the absolute path to the feature binary in `pilot`. Check the intended
decision and listener. Start it in a dedicated terminal and wait for
`proxy ready` before running either client.

```sh
"$pilot" pilot-check pilot.conf &&
"$pilot" pilot-inspect pilot.conf &&
"$pilot" pilot-serve pilot.conf
```

For HTTPS, create `curl.conf` with the following settings.

```text
proxy = "https://127.0.0.1:18443"
proxy-basic
proxy-cacert = "listener-ca.pem"
proxy-user = "USER:PASSWORD"
```

For SOCKS5 TCP, use this file instead. The `h` passes the name to Wayvex.
Local resolution can disclose names or result in a refused IP. The local
SOCKS exchange is plaintext and cannot authenticate the listener. Verify
ownership of the port before sending any secrets.

```text
proxy = "socks5h://127.0.0.1:11080"
socks5-basic
proxy-user = "USER:PASSWORD"
```

From the private directory, use a fresh output path and compare the digest
to an independently known value. Never consume a partial download.

```sh
env -i HOME="$PWD" PATH=/usr/local/bin:/usr/bin:/bin \
  curl -q --config curl.conf --noproxy '' --http1.1 --proto '=https' \
  --no-location --retry 0 --max-time 8 --fail --silent \
  --cacert origin-ca.pem --output file.bin https://origin.test:19443/file &&
sha256sum file.bin
```

For Git, create a separate `git.conf` with absolute paths. Use the HTTPS
variant below, or for SOCKS5h set the proxy to
`socks5h://USER:PASSWORD@127.0.0.1:11080` and omit the two
`proxyAuthMethod` and `proxySSLCAInfo` lines.

```text
[http]
    proxy = https://USER:PASSWORD@127.0.0.1:18443
    proxyAuthMethod = basic
    proxySSLCAInfo = /absolute/path/listener-ca.pem
    sslVerify = true
    sslCAInfo = /absolute/path/origin-ca.pem
    version = HTTP/1.1
    followRedirects = false
    maxRetries = 0
[credential]
    helper =
    interactive = false
```

Check a known ref and its exact object ID. Keep the working directory
free of other Git or client settings.

```sh
env -i HOME="$PWD" XDG_CONFIG_HOME="$PWD" PATH=/usr/local/bin:/usr/bin:/bin \
  GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$PWD/git.conf" \
  GIT_CEILING_DIRECTORIES="$(dirname "$PWD")" GIT_TERMINAL_PROMPT=0 \
  GIT_ALLOW_PROTOCOL=https git -c protocol.version=0 ls-remote --quiet \
  --exit-code --refs https://origin.test:19443/repo.git refs/heads/main
```

## Delegate names to an authorized gateway

For [pilot 4](README.md#delegate-an-exact-list-of-https-sites) keep the
same private client configurations. Use one of the approved HTTPS names
on the default port, omitting `:19443`. Use the site's trusted CA bundle.
Never substitute the gateway or listener root for origin verification.
Unlike a local resolver profile, only the authenticated gateway resolves
the name. It must independently enforce the final address restrictions.
Disable automatic redirects even when more than one site is allowed.
Keep the proxy in the foreground and check its readiness first.

## Diagnose and recover

- Check the [aggregate counters](README.md#live-configuration-and-counters)
  with `kill -USR1 "$pid"` only after confirming the running process.
  No admission suggests a wrong port or stopped listener. Capacity is
  eight sessions. Setup, idle and total limits are 5, 30 and 300 seconds.
- In these fixtures curl reports 7 for an unavailable port, 22 or 97 for a
  denied tunnel and 60 or 35 for certificate or handshake failure. Git
  can return 128 in all these cases. Check the generation, trust files,
  clock, identity, method, policy and port before drawing conclusions.
  Never disable verification, send a proxy password as origin credentials
  or retry directly.
- After changing policy or rotating credentials, wait for
  `proxy reloaded generation=N`. A rejected reload leaves old access
  active. If uncertain, block egress independently and stop the process.
  Recheck denials before resuming.
- Stop clients first, terminate Wayvex and verify exit. Remove temporary
  client files and credentials. Restore a previous verified binary and
  matching files only with all revocations preserved. Keep stopped if
  that cannot be proven. These checks establish CLI behavior only.

## Prepare a private profile offline

Use `prepare_client.py` with a trusted pilot executable from the same
checkout. Run as the user who will start the proxy. Use Linux, Python
3.11 or newer, cryptography (tested with 43 and 50) and OpenSSL with TLS 1.3.
The helper does not start the listener or test an external connection.
It generates configuration for a single listener and one authorized
HTTPS gateway. It never reads your curl or Git settings.

### Inputs

From the repository root, create a fresh private directory outside any
checkout. Use only letters, digits, periods, underscores and hyphens in
path components. Avoid links and shared writable parents. Use an
independently trusted location for these files.

```sh
umask 077
pilot="$PWD/proxy/target/pilot/debug/wayvex"
work=$(mktemp -d "$HOME/.wayvex-XXXXXXXX") &&
mkdir -m 700 "$work/input" "$work/home"
```

Put the following five single-link regular files in `$work/input`. Each
must be owned by you and have mode 0400 or 0600. The input directory
and output parent must be yours with mode 0700. Use trusted ancestors
owned by the system or your user. Keep the input and output trees free
of other writers throughout preparation.

| File | Contents |
| --- | --- |
| `settings` | ASCII rows as below, LF endings, no comments. |
| `gateway.auth` | A dedicated Basic pair from the gateway operator in [credential file format](README.md#hop-authentication). |
| `gateway.der` | One independently verified DER leaf certificate for the gateway, used as a pin. |
| `root.der` | One authorized DER trust root for the gateway. |
| `origins.pem` | A trusted PEM CA bundle for the websites, up to 4 MiB. |

Obtain the root and pin via a trusted channel. Confirm their fingerprints
out of band. A certificate downloaded from an unverified endpoint cannot
establish the gateway identity. Keep the gateway private key on the
gateway. Use separate trust anchors for the gateway and websites.
The tool rejects the gateway root or leaf in the origin CA store, even
inside a larger bundle, including reuse of their public keys. Supply only
standard `CERTIFICATE` PEM blocks for independently selected website CAs,
with whitespace between blocks. Other labels, comments and keys are rejected.
Only validated certificates are written to the new bundle.
Keep all these inputs out of Git and logs. Use a private editor
or a protected file transfer for credentials. Avoid passwords in commands.

For a test gateway on loopback, `settings` could contain

```text
listen https 127.0.0.1:18443
upstream https loopback 127.0.0.1:20443 gateway.test
site origin.test:443
site second.test:443
```

For SOCKS5 TCP replace just the first line with
`listen socks5 127.0.0.1:11080`. The helper uses 127.0.0.1 and a
non-privileged port. For personal use, supply your independently approved
gateway scope, numeric peer, TLS identity and 1–32 exact site names
under the [delegation rules](README.md#delegate-an-exact-list-of-https-sites).
It is the gateway's responsibility to restrict DNS and final egress.
P5 still applies to infrastructure qualification.

### Generate, inspect and start

```sh
profile="$work/profile"
python3 -B proxy/prepare_client.py "$pilot" "$work/input" "$profile" &&
"$pilot" pilot-check "$profile/pilot.conf" &&
"$pilot" pilot-inspect "$profile/pilot.conf"
```

Stop on any failure. Never start with a pre-existing profile after a
failed preparation. The output directory must not exist. All files are private. The helper
makes a fresh random application credential and a deny-by-default policy.
For HTTPS it also creates a separate listener CA and a leaf for 127.0.0.1
valid for about seven days. It retains only the public CA certificate.
The gateway credential is copied into a separate private file, never
into `curl.conf` or `git.conf`. Keep the directory in place because the
client settings include absolute paths. The helper checks the files with
both offline pilot commands. Compare the protocol, number of sites and
allowed count to your intent. A valid file does not guarantee that the
remote will present the correct certificate.

Start the service in the foreground in one terminal and wait for
`proxy ready`. Confirm ownership of the process and port.

```sh
"$pilot" pilot-serve "$profile/pilot.conf"
```

For a separate terminal, set `work` to the same private directory and
set `profile="$work/profile"`. Use the same synthetic sites above only
with your own running test fixtures. These commands do not install the
proxy system-wide. Restrict client egress to the listener independently,
and Wayvex to the authorized gateway. An empty or missing config can
otherwise allow a direct connection. Keep the checked files unchanged
while running the following block.

```sh
(
  set -eu
  profile="$work/profile"
  cd "$work/home"
  test -s "$profile/git.conf"
  test -s "$profile/curl.conf"
  grep -Eq '^proxy = "(https|socks5h)://127\.0\.0\.1:[0-9]+"$' "$profile/curl.conf"
  env -i HOME="$PWD" PATH=/usr/local/bin:/usr/bin:/bin \
    git config --file "$profile/git.conf" --get http.proxy \
    '^(https|socks5h)://[0-9a-f]{32}:[0-9a-f]{64}@127\.0\.0\.1:[0-9]+$' >/dev/null
  env -i HOME="$PWD" PATH=/usr/local/bin:/usr/bin:/bin \
    curl -q --config "$profile/curl.conf" --head https://origin.test/file \
    --output /dev/null --write-out '%{response_code}\n'
  env -i HOME="$PWD" XDG_CONFIG_HOME="$PWD" PATH=/usr/local/bin:/usr/bin:/bin \
    GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$profile/git.conf" \
    GIT_CEILING_DIRECTORIES="$work" GIT_TERMINAL_PROMPT=0 GIT_ALLOW_PROTOCOL=https \
    git -c protocol.version=0 ls-remote --quiet --exit-code --refs \
    https://origin.test/repo.git refs/heads/main
)
```

Stop all clients before stopping Wayvex. To rotate, generate a new
directory and pair. Reapply any policy denials before starting. The helper
grants all named sites in the input, so remove revoked names there too.
Verify the new status before switching clients. Remove old profiles and
revoke old credentials after shutdown. For a rejected command, check
the input names, permissions, certificate format and build without
turning on tracing. A forced kill or system failure can leave partial
files. Treat these as secrets and discard incomplete profiles before
trying a fresh directory. See [recovery](#diagnose-and-recover).

## Run one read-only task

For a single command use the same [five inputs](#inputs) in a writable
private directory. Start in the repository root. Leave the selected port
free and stop any existing listener on it first. The command starts its
own pilot. It waits for that child's acknowledgement after binding.
A process already listening on the port receives no request. For SOCKS5h,
change the first input row to `listen socks5 127.0.0.1:11080`. Use only
a trusted single-user Linux machine with pidfds and child subreaper
support. Use current security-patched curl and Git from trusted system
paths (tested with curl 8.14.1 and Git 2.56.1). Git needs HTTPS, SOCKS5h,
`--no-lazy-fetch` and `http.maxRetries` support.

Each of the following examples is independent. They assume the local
fixture in [Inputs](#inputs) and the matching operator-run test services.
Use the same form with your own approved gateway and listed site. Do
not use these commands to extend the public connectivity check.

```sh
python3 -B proxy/use_client.py "$pilot" "$work/input" head https://origin.test/file
python3 -B proxy/use_client.py "$pilot" "$work/input" download https://origin.test/file "$work/download"
python3 -B proxy/use_client.py "$pilot" "$work/input" ref https://origin.test/repo.git
python3 -B proxy/use_client.py "$pilot" "$work/input" clone https://origin.test/repo.git "$work/clone"
```

Use only simple public paths. URLs are visible in process arguments and
may remain in shell history. Use lowercase ASCII names on port 443 and
no secrets, accounts, cookies, query, fragment, encoded path, wildcard,
dot segment or automatic redirect. The input is the source of permission.
Remove revoked names there before running the helper. A separate profile's
policy does not change these grants. A fresh private profile under the
input directory restricts each action to the single selected name. No
application settings are installed. Use an independent egress restriction
for the clients and gateway.

| Action | Result on success |
| --- | --- |
| `head` | One verified final 2xx status. No response headers on the terminal. |
| `download` | HTTP 200 with one explicit length. Check the byte count and SHA-256 of `file.bin` against a separately trusted value before use. |
| `ref` | The advertised HEAD object ID. No account prompts or token handling. |
| `clone` | The HEAD commit ID of a depth-one, single-branch smart HTTPS clone in `repo`. |

For downloads you can require a separately trusted SHA-256 before the
helper publishes the file. Append `--sha256 "$expected"` after the new
output directory. Use exactly 64 ASCII hex digits in either case. The
digest is visible in process arguments. Use a public checksum obtained
independently. Only the helper reads this option. A malformed value
blocks startup and a mismatch rejects the transfer with stage `digest`.
The output directory cannot be the bare option `--sha256`. Spell a
literal directory of that name as `./--sha256`. Failed downloads remove
only their own file. Investigate any unexpected entries left in the directory.

Downloads require Linux procfs and a filesystem and C library supporting
`renameat2` with `RENAME_NOREPLACE`. The helper verifies file identity,
size and digest before and after listener shutdown and checks the final
name after the rename. Keep the directory private with no other writers.
Use the file only after a clean exit and a matching result. Without an
expected digest the reported hash still needs an independent comparison.

Use a new output directory under a private 0700 parent. Partial transfers
are never named `file.bin` or `repo`. Clones have no checkout, templates,
hooks, submodules or retained remote. A non-smart advertisement can cause
Git to ask for HEAD on the same site before rejecting shallow transfer.
After stopping the listener the helper removes the remote and verifies
the only branch, HEAD, history length and object connectivity offline.
Treat all received data as untrusted. Verify the commit independently.
Any later network operation needs its own proxy configuration.

Allow 270 seconds per task, including startup and offline checks. The
underlying 5-second setup, 30-second idle and 300-second session limits
still apply. Output is limited to 64 MiB per file and 4096 entries, with
the same total byte budget sampled during transfer and checked before
returning success. Temporary space may peak higher. This does not limit
decompressed Git memory. Apply separate disk and memory quotas for
untrusted repositories. Text output and accepted HTTP headers are bounded
to 64 KiB. Files without an explicit length or with chunked encoding will
fail the download check.

On failure, check the reported stage, free port, selected URL, file
permissions and independent trust material. Do not turn on tracing of
traffic or credentials. Ctrl-C cancels the client group before stopping
the listener. After an abrupt kill, verify all processes have exited and
discard leftover `wv-*` scratch and partial outputs in private storage.
See [recovery](#diagnose-and-recover) before retrying.
