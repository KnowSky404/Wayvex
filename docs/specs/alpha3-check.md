# Alpha.3 · offline proxy configuration check

Revision 1.0 · C2/R2 · [WVX-003](https://github.com/KnowSky404/Wayvex/issues/64)
· base 658aa38

A tester needs to validate a proxy file before starting a listener.
The opt-in binary accepts `wayvex check FILE`. FILE is a literal OS path,
even when named `--help`. Supply only trusted files and synthetic inputs.

- **A3-01** Reuse the exact `serve` loader, including relative policy,
  authentication and TLS files, and stop before building a runtime. A valid
  configuration prints `valid proxy configuration` on stdout and exits 0.
  A policy denying every target can be valid. DNS grants never trigger a
  lookup. Port availability, connectivity and authentication remain unknown.
- **A3-02** Wrong arity prints `Usage: wayvex check FILE` on stderr and
  exits 2. Any load failure prints `invalid proxy configuration` on stderr
  and exits 3. Each message ends with one newline. The other stream stays
  empty. Never echo paths, credentials, targets or underlying errors.
- **A3-03** Keep the default build, shared help, v1 commands and `serve`
  behavior unchanged. No new dependencies or network permissions.

## Verification and rollback

Run the [proxy checks](../../proxy/README.md#verification), including
[CLI cases](../../proxy/tests/check.rs). On isolated Linux save the example
from the [DNS contract](alpha2-dns.md#grants) as dns.conf, then run

```sh
strace -f -qq -e trace=%network,epoll_create,epoll_create1 -o trace.log proxy/target/debug/wayvex check dns.conf
```

Expect exit 0 and an empty trace. Remove the resolver line, repeat and
expect exit 3 and an empty trace. Check both streams against A3-01/02.

A successful check describes files at read time. Startup reloads them.
Static path explanations and detailed diagnostic categories remain separate
work. To roll back, remove the check step from scripts and restore the
previous binary with its matching configuration. No file migration is needed.
