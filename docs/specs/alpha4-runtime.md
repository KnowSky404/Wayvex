# Alpha.4 · replace a running proxy configuration

Revision 1.0 · C2/R3 · base 9ae8a7c · [WVX-008](https://github.com/KnowSky404/Wayvex/issues/69)

Only the optional Linux proxy on owned loopback changes. Keep the existing
file grammar, explicit resolver grants, strict TLS, synthetic credentials,
session limit and offline CLI. No administrative socket or dependency.

## R1 · replace or retain

After `proxy ready`, a trusted operator may send SIGHUP to the serve PID.
Read the original path and all its inputs with the existing startup loader
on a dedicated worker. Allow one in-flight load. Signals can coalesce.
Reject a load after five seconds or if the worker fails. Discard late
results and reject further reloads until a timed-out worker finishes.
The process can stop without waiting for a blocked file read.
Stage immutable, version-specific referenced files first and atomically
rename the complete top-level file into place. Keep inputs stable until
acknowledgement. Use trusted local regular files only.

Generation starts at 1. Require the same bind address, listener protocol
and authentication requirement. Invalid input, a changed listener or
generation exhaustion retains the active snapshot, sessions and caches.
Emit `proxy reload rejected generation=N` on stderr. To recover, correct
the inputs or restore a known-good file and signal again. Failed reload
does not revoke anything. For emergency withdrawal stop the process.

## R2 · revocation barrier

While validating, serve with the previous generation. Before activation,
pause admission, abort and join all old session tasks including setup,
DNS and established transfers, and discard all old config and cache state.
Only then acknowledge `proxy reloaded generation=N` and resume admission.
Even unchanged sessions reconnect. Bytes already handed to the OS cannot
be recalled. No stale fallback or revival of an older generation. Reload a
known-good file as a new generation for rollback. Stop takes priority over
a pending load. SIGTERM and SIGINT keep the existing two-second grace for
established sessions and cancel setup. A session task panic fails closed.

## R3 · inspect counts

SIGUSR1 requests one stderr line with only decimal counters in this order.

```text
proxy stats generation=1 admitted=0 pending=0 active=0 closed=0 overflow=0 payload_bytes=0
```

Counts span generations for the process lifetime. Pending means admitted
before transfer. Active means transfer has begun. Closed includes aborted
and failed sessions. Overflow counts connections refused at capacity.
Payload counts successful relay writes in both directions, including tunnel
early data and HTTP body bytes, excluding headers and transport framing.
Counters saturate. No addresses, names, file paths or credentials. Drain
stderr and serialize requests, waiting for each response.

## R4 · evidence and recovery

Test invalid files and bind changes with active traffic, apply and restore
policy, revoke live tunnels and pending setup, warm a DNS cache and prove
a fresh lookup after replacement. Verify counter conservation, redaction,
capacity, shutdown and unchanged offline output. Keep tests opt-in and use
only owned loopback peers. Restore the reviewed Alpha.3 binary and matching
files on failure. Disable signal automation before reverting.

| Requirement | Startup loader | Session barrier | Aggregate counters |
| --- | --- | --- | --- |
| R1 Preserve valid state on failure | X | 0 | 0 |
| R2 Enforce revocation | X | X | 0 |
| R3 Report session state | 0 | X | X |
| R4 Verify recovery | X | X | X |
