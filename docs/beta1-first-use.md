# Beta.1 first-use trial

B3 · Revision 1 · [#81](https://github.com/KnowSky404/Wayvex/issues/81)

## Coordinator preparation

Invite three people who have never used Wayvex. Run separate sessions with
fresh environments. Give each person only sections 1–5 and Failure handling.
Keep the answer key and worksheet separate. Let each person work independently.
Explain that the trial identifies difficult steps, who will
see the anonymous notes and when the notes will be deleted. Ask for explicit
agreement to participate **and** to record only elapsed times and blockers.
Start only after both agreements. Anyone may decline or stop at any time.
On withdrawal, stop the trial and discard that person's notes. Disable
recording, shell history and terminal logging. Never collect names, screen
captures, command output or logs.

Use a trusted, disposable, isolated Linux x86-64 GNU host with Python 3.11+,
curl, GNU tar and sha256sum. Reserve loopback ports 1080 and 18080 for this
trial. Open four Bash terminals in the same fresh private directory. Supply the two
unsigned candidate archives and the approved SHA-256 values through a
separate trusted handoff. Use only the synthetic inputs below. Leave DNS,
system proxy settings, signal automation and real credentials out of the trial.
Stop at any unexpected result and follow [Failure handling](#failure-handling).

## 1. Verify both builds

Use the four prepared terminals on the isolated host. Use only these
synthetic files and loopback addresses. Stop at any unexpected result and
follow [Failure handling](#failure-handling). Keep terminal A open throughout
the trial. In A run

```sh
umask 077
a4=wayvex-0.2.0-alpha.4-x86_64-unknown-linux-gnu
a3=wayvex-0.2.0-alpha.3-x86_64-unknown-linux-gnu
sha256sum "$a4.tar.gz" "$a3.tar.gz"
```

Compare both digests with the trusted values before extracting anything.
A checksum bundled with an unsigned archive cannot authenticate its source.
After both match, run each line separately. Require all internal checks to
pass and versions `0.2.0-alpha.4` and `0.2.0-alpha.3`, in that order.

```sh
tar -xzf "$a4.tar.gz" && (cd "$a4" && sha256sum --check --quiet SHA256SUMS) && echo "Alpha.4 verified"
tar -xzf "$a3.tar.gz" && (cd "$a3" && sha256sum --check --quiet SHA256SUMS) && echo "Alpha.3 verified"
"$a4/wayvex" --version
"$a3/wayvex" --version
```

## 2. Start the fixtures and proxy

In terminal B, serve only a fresh directory with one synthetic file.
Wait for the HTTP server to start.

```sh
mkdir origin && printf 'Wayvex loopback OK\n' > origin/check.txt
python3 -I -B -m http.server 18080 --protocol HTTP/1.1 --bind 127.0.0.1 --directory origin
```

In terminal C, start a guard on the other address. Wait for `guard ready`.
Any connection here is a safety failure. Keep both fixtures running.

```sh
python3 -I -B - <<'PY'
import socket
with socket.create_server(("127.0.0.2", 18080)) as guard:
    print("guard ready", flush=True)
    try:
        guard.accept()[0].close()
        raise SystemExit("STOP: unexpected connection")
    except KeyboardInterrupt:
        pass
PY
```

In A, prepare the two separate configurations and the candidate policy.

```sh
cat > alpha3.conf <<'CONF'
proxy 1
listen http 127.0.0.1:1080
allow 127.0.0.1:18080
default direct
CONF
cat > alpha4.conf <<'CONF'
proxy 1
listen http 127.0.0.1:1080
allow 127.0.0.1:18080
allow 127.0.0.2:18080
policy trial.wvx
CONF
cat > trial.wvx <<'POLICY'
wayvex 1 100 10
candidate local direct
candidate stop reject
group yes local
group no stop
rule block ip 127.0.0.2 no
default yes
POLICY
"$a4/wayvex" check alpha4.conf
```

After `valid proxy configuration`, run the proxy in A and wait for `proxy ready`.

```sh
"$a4/wayvex" serve alpha4.conf
```

## 3. Verify forwarding

In terminal D, force curl through the trial proxy even for loopback.
Expect `Wayvex loopback OK` and `HTTP 200`. Check that B received the GET.

```sh
curl -q -sS --max-time 5 --noproxy '' --proxy http://127.0.0.1:1080 -w 'HTTP %{http_code}\n' http://127.0.0.1:18080/check.txt
```

## 4. Diagnose a denial

In D, request the second address. Expect `HTTP 403` and no activity in C.
Run the offline inspection and explain which grant and policy rule account
for the refusal. Explain why the file passed validation. Keep the output local.

```sh
curl -q -sS --max-time 5 --noproxy '' --proxy http://127.0.0.1:1080 -w 'HTTP %{http_code}\n' http://127.0.0.2:18080/check.txt
./wayvex-0.2.0-alpha.4-x86_64-unknown-linux-gnu/wayvex inspect alpha4.conf
```

## 5. Restore Alpha.3 and stop

In A press Ctrl-C once. Wait for the prompt and immediately run `echo "$?"`.
Require zero. Keep SIGHUP and SIGUSR1 automation disabled. Check and start
the earlier binary with its own saved configuration.

```sh
"$a3/wayvex" check alpha3.conf && "$a3/wayvex" serve alpha3.conf
```

Wait for `proxy ready`. Repeat both curl commands in D. Require the same
body and 200, then 403 with the guard still waiting. In A stop the proxy
again and verify exit zero. Stop B and C with Ctrl-C. Discard the disposable
environment. The per-command curl options leave no proxy setting behind.

## Failure handling

Stop the proxy and both fixtures. If a port is occupied, leave the other
process alone. On a digest mismatch, unexpected connection, wrong decision
or failed rollback, keep the proxy stopped and pause further trials.
Report only the agreed blocker category. The coordinator should resolve
the cause, review the [safety plan](specs/alpha3-safety.md) and repeat
the [automated rehearsal](releases.md#automated-first-use) on verified
inputs before resuming. Record a need for help as a blocker. Coached
retries and automated runs cannot count as independent first uses.

## Coordinator check and anonymous worksheet

After the participant explains the denial, check for grant 2,
`decision=deny-reject` and the `block` rule. Validation accepts a policy
that explicitly refuses a granted destination. Alpha.3 omits that grant.
Neither attempt may reach the guard.

Use one unlinked copy per consenting participant. Time each step from
the first instruction until its expected result or the first blocker.
For diagnosis, stop timing after the explanation. Leave unattempted steps
blank. Use only short categories such as checksum, startup, forwarding,
explanation, recovery or help. Keep no participant identifiers or timestamps.

| Step | Elapsed seconds | Blocker category or none |
| --- | --- | --- |
| Verify | | |
| Start | | |
| Forward | | |
| Diagnose | | |
| Restore and stop | | |

The goal is three independent completions of all five steps without help.
Keep [#81](https://github.com/KnowSky404/Wayvex/issues/81) open until
human evidence supports that conclusion. Review repeated blockers before
another round. This protocol records no trial results.
