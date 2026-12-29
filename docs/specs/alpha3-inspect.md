# Alpha.3 · inspect static proxy decisions

Revision 1.0 · C2/R2 · base 6a7d50c · [WVX-004](https://github.com/KnowSky404/Wayvex/issues/65)
and [WVX-005](https://github.com/KnowSky404/Wayvex/issues/66)

Use the optional development binary to inspect a trusted proxy configuration
before opening a listener. The published Alpha.2 binary lacks this command.

```sh
wayvex inspect proxy.conf
```

For example, save this file as proxy.conf in a private directory.

```text
proxy 1
listen mixed 127.0.0.1:1080
allow origin.test:80 127.0.0.2
default direct
```

The first grant pins a name to an address. HTTP Direct cannot use a static
name pin. SOCKS can. The report is

```text
grant=1 protocol=http decision=deny-http-pin dns=off runtime=unknown
grant=1 protocol=socks5 decision=direct dns=off runtime=unknown
```

## A65 · static routing

Each allow entry gets one line per inbound protocol in declaration order.
Count grants and outlets separately starting at 1, including unused outlets.
HTTPS uses the HTTP decision and SOCKS5h uses the SOCKS5 decision.
Mixed lists HTTP first. Unlisted authorities have no grant and remain denied.

| Decision | Meaning |
| --- | --- |
| direct | Direct routing passed the static checks. |
| outlet-N | The Nth outlet declaration was selected. |
| deny-reject | Policy explicitly rejected the request. |
| deny-unavailable | The matched group has no available choice. |
| deny-disagreement | A name lacks an agreeing local address set. Check every pin or DNS grant address. |
| deny-unmapped | The policy candidate has no matching outlet. |
| deny-incompatible | The selected outlet cannot carry this grant. |
| deny-http-name | HTTP requires a .test name and drops other names before routing. |
| deny-http-pin | HTTP Direct cannot use a fixed name pin. |

A fixed default must compile successfully. A missing default outlet fails
configuration loading. A policy denial can be a valid result. The compiler
records the same decisions used to build the startup route table and applies
the same protocol filter as the connection handler. Only explicit local
DNS grants say `dns=granted`. Neither value describes upstream resolution.
No runtime, socket, lookup or dial is needed. Authentication, resolution,
port availability and final connectivity stay unknown. Startup reads files
again and can see changes.

## A66 · safe diagnostics

One literal file argument is required. Success returns 0 with a complete
report on stdout. Wrong arity returns 2 with `Usage: wayvex inspect FILE`.
Loading errors return 3 with `invalid proxy configuration: CATEGORY`.
Errors go to stderr only, with a trailing newline. No partially compiled
report is printed. Categories identify the failed stage.

| Category | What to check |
| --- | --- |
| input | Readable regular UTF-8 file within 64 KiB |
| header | First line must be `proxy 1` |
| listener | Listener syntax, local bind address, TLS and authentication files |
| resolver | One distinct resolver exactly when local DNS grants require it |
| grant | Allow syntax, count, order, duplicates and endpoint conflicts |
| outlet | Outlet declaration, identity, endpoint conflicts, TLS and credentials |
| policy | Relative file reference, readability, v1 syntax and usable default |
| selection | Final directive, default outlet mapping and grant compatibility |

Keep diagnostics local. Reports reveal counts and policy outcomes. Never
include raw identifiers, names, addresses, paths, credential data or library
errors. Existing check, serve, default CLI and shared help remain unchanged.

## Verification and recovery

Run [proxy checks](../../proxy/README.md#verification). The
[CLI cases](../../proxy/tests/inspect.rs) compare both streams and exit
codes. The [table comparison](../../proxy/src/config/inspect.rs) checks
startup routes against the report. Repeat the [system call check](alpha3-check.md#verification-and-rollback)
with inspect on valid and invalid DNS files. Expect empty traces.
To roll back, remove inspect from scripts and restore the previous binary
with its matching configuration. No migration or added dependencies.

| Requirement | Shared loader | Route table and protocol filter | Redacted output |
| --- | --- | --- | --- |
| A66 classify invalid files | X | 0 | X |
| A65 explain allowed and denied decisions | X | X | X |
| Preserve startup behavior | X | X | 0 |

Keep rendering downstream of compilation. Buffer the bounded report until
all grants succeed to avoid printing misleading partial decisions.
