# A01 · Isolated fixture input and outcomes

This is a design contract for the first owned test fixture under the
[alpha scope](deferred-reality.md). It refines [A01.1–6](outbound-fixture.md)
at `a680a699a1c2cd47849f113276c1bfe67d1a352baaa78d54b186bf2efb06415c`.
Only the offline subset below can proceed under the separate
[repository exception](../../AGENTS.md). All invocation, isolation,
identity, transport and lifecycle behavior remains proposed.

## Offline prototype

Require independent local and remote code and security approval of this
scope and merge it before coding. Limit implementation to a private
`#[cfg(test)]` module registered in `src/lib.rs` under [B01](offline-core.md),
with dependency-free Rust and synthetic in-memory inputs. No CLI or
runtime entry point, files, sockets, DNS, context, resolver or connector
calls, secret material, authentication, TLS, handshake, codec integration
or release changes.
Keep the existing policy engine and request codec unchanged.

- **F1** Parse the [bounded input](#one-bounded-input) into typed fields.
  Exercise A01.7 grammar and size cases, including the example, both IP
  families and exact limits. Treat the slot as an inert label. Return
  only `invalid_config` for malformed input, invalid snapshot or a route
  that does not name a declared route candidate.
- **F2** Apply only [startup step 2](#startup-in-order) once. Exercise
  rule and default selection, freshness, unusable default and rejected
  choices from A01.1–2. Return `policy_denied` for a valid snapshot
  that fails selection. Success means only a matching policy decision.
  Keep diagnostics fixed and free of input. No external hooks or I/O.
- **F3** Compare the previous and proposed ordinary binaries on A01.6
  synthetic cases, including unsupported `fixture`. Match exit status,
  stdout and stderr byte for byte.

These checks cannot establish ownership, runtime counters or interoperability.
A01 through A04 remain open. Revert the module and its registration to
withdraw the prototype before reverting this exception.

## Invocation and authority

Reserve exactly `wayvex fixture` for the opt-in test build. The harness
invokes the same command dispatcher in process with a fresh, single-use
fixture context. The context supplies an immutable byte slice, endpoint
ownership records, an identity resolver, synthetic stream expectations,
a monotonic clock and a stop signal. Arguments, environment variables,
paths and standard input cannot supply a context. There is no ambient
or default context.

The ordinary binary continues to treat `fixture` as unsupported (exit 2).
In the test build the dispatcher rejects extra arguments before accessing
the context. The harness owns invalidation on every return, including
this usage error. It discards the unused context without resolving a slot.
An exact invocation in that build without a valid context fails with
`isolation_failed`. Never start a listener from a help or snapshot command.
The fixture is a test entry point. A user-facing transport command would
need separate review.

## One bounded input

The complete slice is 1–65,536 bytes, including all separators and the
snapshot. Check this before copying or decoding. The harness must enforce
the cap while assembling it. Reject overflow without parsing a prefix.
This synthetic example includes a final LF.

```text
wayvex-fixture 1
profile tcp vless reality
flow ""
listen 127.0.0.1:41001
peer 127.0.0.1:41002
destination 127.0.0.1:41003
route west
identity slot-1
policy
wayvex 1 100 10
candidate west route 90 up
candidate deny reject
group selected west
group safe deny
rule local ip 127.0.0.1 selected
default safe
```

- Require exactly those first nine ASCII lines in order, with single
  spaces, case as shown and LF terminators. No trimming, escapes, comments,
  optional lines or repeated fields. The first three lines and the ninth
  are literal. The two double quotes are the sole empty-flow token.
- The three address values each use `127.0.0.1:PORT` or `[::1]:PORT`.
  PORT is 1–65535 in ASCII decimal without a sign or leading zero. Compare
  parsed address and port pairs for distinctness. Reject aliases, zone
  identifiers, names, wildcards and mapped addresses. Never resolve a name.
- The route value is a case-sensitive v1 ID of 1–64 bytes naming a
  declared `route` candidate. The identity value is a non-secret slot label
  of 1–32 ASCII letters, digits, underscores or hyphens. A syntactically
  valid label has no authority by itself. Only a slot provisioned by this
  context may resolve.
- All remaining bytes form one UTF-8 [v1 snapshot](../../README.md#snapshot-version-1).
  Use the existing parser, graph validation and revision-1 capture with
  the header's NOW. Preserve v1 whitespace, final-line and freshness
  semantics. Reject an unusable default even on a healthy match. Suppress
  raw parser diagnostics. The envelope caps do not change standalone v1.

## Startup in order

Stop at the first failure. Before step 5 the fixture performs no binds,
outbound connects or probes. The harness can allocate isolation and assign
endpoint roles without opening a socket.

1. Check invocation and consume the context once. Require a fresh private
   Linux network namespace with only loopback. Admit only the harness
   and its owned processes, with no external egress, no DNS service and
   no inherited network sockets. Fail closed if isolation is unavailable.
2. Validate the whole input and capture one snapshot. Evaluate only the
   fixed destination's IP as `ip`, never the listener, peer or a host string.
   Accept only `Action::Route` with the exact configured candidate, whether
   selected by a rule or the default. Direct, reject, unavailable or another
   winner ends startup with `policy_denied`. Never reselect or reread.
3. Match each parsed endpoint to its assigned role in this context.
   Require exclusive ownership of every auxiliary target as well. The
   harness owns all endpoints for the entire run. Refuse a mismatch or
   stale reservation even for a valid loopback address.
4. Resolve the slot once against this run's synthetic identity and expected
   peer parameters. Missing, expired or wrong-run material fails before any
   connection. Keep one run-scoped owner, lend only to admitted sessions,
   and keep each handshake's transient state separate. No reuse across
   runs, persistence, debug rendering or application access to key material.
5. Start the owned peer and destination, verify their roles through the
   harness, then bind the exact listener once. Signal readiness privately.
   No bind-and-release port checks or automatic port substitution. If
   setup fails, tear down even partially created resources. Loss of
   isolation or ownership at any time aborts all activity without drain.

## Session and shutdown rules

- Reserve one of 32 permits before spawning work, allocating relay buffers
  or connecting. Hold it through connection, authentication, relay and
  cleanup. At capacity close the extra accepted socket immediately, count
  `overloaded` and continue. No pending application queue. Session failure
  closes that session without retry. Release its permit exactly once.
- Make at most one outbound attempt per admitted session, only to the
  assigned peer. From admission allow **5 seconds total** through peer
  authentication. No VLESS header or application write before success.
  Withhold downstream payload until the response header is accepted under
  a separately reviewed framing contract.
- Cap relay payload capacity at **16 KiB per direction** per permit
  (1 MiB at capacity). Apply backpressure when full. No extra payload queue.
  Provider, framing, kernel and task memory need separate accounting in A02
  and A03. The input and relay limits do not bound total process memory.
- Start **30 seconds** of inactivity at authentication and reset only on
  positive application-byte progress to the opposite writer. Readiness,
  headers and empty writes do not count. On EOF flush the bounded pending
  bytes in that direction, half-close its writer and drain the other side
  under the same deadlines.
- Count a session as complete only after accepting the response header,
  finishing both halves cleanly and verifying positive application bytes in
  **both** directions. The harness compares the exact synthetic streams at
  the receiving ends in memory. Empty, short, extra or differing payload on
  an otherwise clean exchange fails. No payload appears in the result.

## Stopping and failure precedence

1. Stop on the first explicit stop request, startup failure, loss of
   isolation or expiry of **60 seconds** from invocation. This last trigger
   includes startup and records `run_timeout` only if still running or
   starting. It cannot restart or shorten a stop already in progress.
2. At that first trigger close admission, cancel setup and unauthenticated
   work and start **one 2-second grace period** for drain and cleanup.
   Only already authenticated sessions may continue ordinary relay work
   during drain, subject to their existing deadlines. An explicit stop at
   59 seconds allows a first qualifying completion at 60.5 seconds, with
   cleanup due before 61 seconds. Loss of isolation always cancels all work
   immediately, even during drain.
3. Release all owned tasks, streams, peers, permits and identity leases
   before grace expires.
   The supervisor terminates stragglers and reports `shutdown_failed` if
   cleanup fails or misses the bound. Neither a new failure nor a second
   stop resets this budget. Ignore subsequent explicit stop requests.
4. Use monotonic time. Check stop state and deadlines before each new
   operation. At equality expiry wins over progress or explicit stop.
   Record one terminal outcome per admitted session. Classify timeout
   or cancellation before errors caused by closing that session. Ignore
   consequent close notifications, but record independent cleanup failures.
5. Select the largest nonzero code across **all** recorded failures during
   startup, admission, sessions and teardown, including sequential failures.
   On simultaneous causes use that same priority for the session. A later
   success cannot erase a failure. Add `cancelled` for cancelled sessions
   or an explicit stop without any qualifying completion by the end of
   drain. Do not add it just because a startup failure required cleanup.

## Result of the fixture invocation

Always leave stdout empty. On success leave stderr empty. On failure emit
only the selected token and LF to stderr, once per invocation. Keep session
observations as bounded, saturating counters per reason inside the harness.
No input, addresses, slot labels, provider errors or payload in diagnostics.

| Exit | Token | Condition |
| --- | --- | --- |
| 0 | none | Explicit stop, at least one verified completion before or during drain, no failure |
| 2 | `usage` | Wrong arguments to the fixture command in the test build |
| 3 | `invalid_config` | Invalid input, graph, snapshot or route binding |
| 4 | `policy_denied` | Valid policy did not select the bound route |
| 5 | `identity_unavailable` | Resolver cannot supply the run's identity |
| 6 | `setup_failed` | Owned peer startup, readiness or listener failure |
| 7 | `cancelled` | Explicit stop without a verified completion, or cancelled session |
| 8 | `overloaded` | Admission refused at capacity |
| 9 | `idle_timeout` | No relay progress within the inactivity budget |
| 10 | `connect_timeout` | Shared connection and authentication budget expired |
| 11 | `transport_failed` | Connection, stream or relay failure without a more specific outcome |
| 12 | `authentication_failed` | Explicit failure to authenticate the peer |
| 13 | `invalid_response` | Malformed, oversized or truncated response header |
| 14 | `exchange_failed` | Clean exchange did not match both expected nonempty streams |
| 15 | `run_timeout` | Automatic stop at the run ceiling |
| 16 | `shutdown_failed` | Cleanup failed or exceeded grace |
| 17 | `isolation_failed` | Missing, reused or untrusted context, role mismatch or lost ownership |

For example, an empty clean exchange after a valid header followed by
explicit stop returns 14, even if there were no qualifying completions.
An explicit stop without any sessions returns 7. A timeout followed by a
close notification retains the timeout. Without proof of credential rejection,
classify a disconnect as a stream or framing failure. Never infer VLESS
authentication from TLS success. Existing commands retain their messages
and codes.

## Review and future acceptance

These are requirements for later authorized tests. The example's snapshot
can already be checked independently with `validate` and `explain`.

| ID | Check |
| --- | --- |
| A01.7 | Accept the example, a bracketed IPv6 variant with a matching v1 IP rule and exactly 65,536 valid bytes. Reject the next byte, short input, repeated or unknown fields, omitted or nonempty flow, invalid UTF-8, invalid ports and endpoint aliases. Check A01.1 counters. |
| A01.8 | With a counter-based fake context test wrong roles, reuse, missing identity and lost ownership. On extra arguments verify one harness invalidation and zero dispatcher accesses. A denied route must never call the resolver or connector. Setup failure must release all earlier resources. |
| A01.9 | With an injected clock test immediately before and at each deadline, blocked writes, one-sided EOF, cancellation during each wait, the 33rd admission and subsequent permit recovery. Assert no delayed writes or retained leases. |
| A01.10 | Check exact streams and status for every row, reverse sequential and concurrent failures, and check empty, one-way and mismatched streams. A successful later session cannot erase overload. Run A01.6 against the previous binary, including unsupported `fixture` in ordinary builds. |

Revert this specification to withdraw the proposal. There is no persisted
state, runtime change or version migration.
