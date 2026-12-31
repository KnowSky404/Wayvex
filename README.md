# Wayvex

Wayvex is a standalone, headless Rust routing core developed independently
of Ordo. It evaluates local policy snapshots and synthetic health data offline.
The default build only describes decisions. It never resolves names,
contacts an endpoint or changes system routes.

The separate [opt-in proxy build](proxy/README.md) supports HTTP/1.1
forwarding and CONNECT on HTTP and HTTPS listeners, SOCKS5 CONNECT
and a mixed plaintext listener.
The [Alpha runtime](docs/specs/alpha-runtime.md) currently dials only
explicit loopback endpoints, either Direct or through one HTTP, HTTPS, SOCKS5 or
SOCKS5h proxy. SOCKS5 supports local pins. Since Alpha.2,
Direct and SOCKS5 also support [explicit loopback DNS grants](proxy/README.md#explicit-loopback-dns)
for approved synthetic names. HTTP, HTTPS and SOCKS5h outlets
can receive explicitly delegated synthetic names. A mixed outlet selects
HTTP, SOCKS5 or SOCKS5h explicitly at startup. HTTPS uses TLS 1.3
to the proxy. CONNECT payloads remain opaque. Each hop can independently
require [Basic over HTTPS or SOCKS username/password](proxy/README.md#hop-authentication).
SOCKS credentials are cleartext. Use ephemeral synthetic credentials only
in an isolated, trusted test environment.
Read the [security policy](SECURITY.md) before reporting a concern.

## Try the Alpha.4 preview

Download the [unsigned Linux x86-64 GNU preview](https://github.com/KnowSky404/Wayvex/releases/tag/v0.2.0-alpha.4)
and follow the [archive verification guide](proxy/ALPHA.md#check-and-run).
Use only owned loopback endpoints on a trusted, isolated host.
The public proxy needs glibc 2.38 or newer. On Debian 12, keep system libraries intact.
Follow the [local source build procedure](docs/beta2-platforms.md#debian-12-source-builds)
and test both executables before switching.

To [try a verified proxy build](docs/releases.md#automated-first-use) on an
isolated Linux host with Python 3.11+, run this from the repository root.
Use `wayvex` at the package root or `proxy/target/debug/wayvex` after the
[proxy build](proxy/README.md#build-and-run). The default Cargo build produces
the offline CLI at `target/debug/wayvex`. Both report the same version.
The trial uses temporary files and private loopback peers. HTTP 403 confirms the
test policy blocked the second request.

```sh
python3 -B scripts/test_first_use.py --smoke /absolute/path/to/wayvex
```

The proxy supports `serve`, [configuration checks](docs/specs/alpha3-check.md)
and [decision previews](docs/specs/alpha3-inspect.md). Read about
[live replacement and counters](proxy/README.md#live-configuration-and-counters)
before using SIGHUP or SIGUSR1. Disable both signals before rolling back
to [Alpha.2](https://github.com/KnowSky404/Wayvex/releases/tag/v0.2.0-alpha.2), which lacks `check` and `inspect`.
See [build verification](proxy/PACKAGING.md) and the [product roadmap](docs/roadmap.md).
The [Alpha.5 network review](docs/specs/alpha5-boundaries.md) keeps Alpha
limited to owned loopback on a trusted, isolated host.

## Experimental network pilot

The separate [TCP pilot](docs/specs/network-pilot.md) requires an opt-in
build. See the [routing rules](docs/specs/pilot-routing.md) for explicit
DNS, one HTTPS upstream and authenticated HTTPS or SOCKS5 TCP listeners.
The [curl and Git tests](proxy/CLIENTS.md) use owned loopback fixtures.
See the [中文快速上手指南](proxy/CLIENTS.zh-CN.md) for local setup and examples.

The [personal client profile](proxy/README.md#delegate-an-exact-list-of-https-sites)
lets users configure individual applications to reach approved HTTPS
sites through one authorized HTTPS proxy. [Prepare the client files](proxy/CLIENTS.md#prepare-a-private-profile-offline)
without changing system settings, or [run one read-only task](proxy/CLIENTS.md#run-one-read-only-task)
using a temporary profile and supervised listener. Infrastructure trials
remain on hold under P5. The separate [manual curl check](docs/specs/public-check.md#check-both-real-curl-paths-manually)
uses just one approved site over managed egress. The default build stays offline.

[中文 Wiki](https://github.com/KnowSky404/Wayvex/wiki) ·
[Offline walkthrough](#try-an-offline-decision) ·
[Separate Debian source builds](docs/beta2-platforms.md#alpha4-builds-at-5874664)

## Build and verify

Use a native linker and [rustup](https://rustup.rs/). From the repository
root, `rustc --version` lets rustup provision the toolchain and components
pinned in `rust-toolchain.toml`. With those installed, all commands run
offline without credentials, services or third-party crates.

In network-dev, if Cargo is missing from the shell, use the prepared
toolchain for this session from the repository root.

```bash
version=$(awk -F'"' '/^channel =/ {print $2}' rust-toolchain.toml)
export PATH="/workspace/.network-dev/tools/wayvex-rust-$version/bin:$PATH"
```

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --frozen -- -D warnings
cargo test --workspace --frozen
cargo build --workspace --frozen
cargo run --frozen -- --help
```

To check only the offline executable contract during development, run
`cargo test --frozen --test cli --test cli_policy --test cli_trace`.
These tests invoke the built binary and check stdout, stderr and exit codes.
Review [help output changes](tests/fixtures/help/) as public interface
changes before updating the fixtures. Run the full checks before merge.

## Try an offline decision

Run `wayvex help validate` or `wayvex help explain` to see the available
options and their order without reading a snapshot. The argument after
`validate` or `explain` is always a file path, even when named `--help`.

```sh
cargo run --frozen -- validate tests/fixtures/policy.wvx
cargo run --frozen -- explain tests/fixtures/policy.wvx host office.example
cargo run --frozen -- explain tests/fixtures/policy.wvx ip 192.0.2.1
cargo run --frozen -- explain tests/fixtures/policy.wvx host office.example --trace
```

The host example prints

```text
rule=office group=preferred candidate=west action=route reason=first-match/fresh-up
```

The preferred group skips a missing observation. Its nested pool skips a
stale observation and picks west before east in member order. Both are fresh.

Append `--trace` to a host or IP explanation to see the rule or default,
groups and candidates examined in order after the usual decision line.
Only use public IDs. The [trace](docs/specs/policy-observability.md)
stops at 64 events or before an ID longer than 64 bytes and prints
`trace truncated` if anything was omitted. The summary and exit code
stay the same. Trace mode reports invalid snapshots as `invalid configuration`
without repeating invalid references.

| Exit | Meaning |
| --- | --- |
| 0 | Help, version, valid snapshot or a decision including intentional rejection |
| 2 | Unsupported command or wrong argument count |
| 3 | Unreadable file, invalid snapshot or invalid target |
| 4 | Matched group has no available candidate |

Top-level help (no arguments, `-h` or `--help`), command help, `valid` and
decisions go to stdout.
Usage and input errors go to stderr. Try `host down.example` with the
same fixture for exit 4 or validate [cycle.wvx](tests/fixtures/cycle.wvx)
for exit 3.

### Check a snapshot export

Run `wayvex validate tests/fixtures/policy.wvx --summary` to compare a
validated export with the expected number of declarations. The example
prints `rules=8 groups=7`. Counts include rules hidden by earlier matches
and unused groups. The default declaration is separate. Equal counts do
not guarantee equal decisions.

Use `--summary` in place of `--diagnostics`. Only a fully valid snapshot
produces counts. Invalid configurations exit 3 with `invalid configuration`
on stderr and no identifiers or partial counts. Plain validation still
prints `valid` on success.

### Limit snapshot input for one command

Append `--max-config-bytes N` once at the end of `validate` or `explain`,
after any `--diagnostics`, `--summary` or `--trace` option. For example, to check a
snapshot against a 256 KiB input budget, run
`wayvex validate FILE --diagnostics --max-config-bytes 262144`.

Use ASCII decimal digits from 1 through 67108864 (64 MiB). Invalid options
exit 2. Without this option there is no CLI size limit. All file bytes count,
including whitespace. The reader checks at most one byte beyond N and
rejects larger inputs before decoding or parsing with exit 3 and
`cannot read configuration: configuration exceeds byte limit` on stderr.
The limit applies to input bytes only. Parsing and evaluation use additional
memory.

### Locate a malformed header

Run `wayvex validate FILE --diagnostics` to identify a bad header field.
For example, a malformed maximum age on the third physical line prints
`line 3: field MAX_AGE: expected unsigned seconds` on stderr and exits 3.
Blank lines count toward the line number. An empty or blank file reports
`HEADER` on line 1. The checker verifies the keyword (`MAGIC`), `VERSION`
and field count before parsing `NOW` and `MAX_AGE`. Extra fields report
`EXTRA`. Diagnostics never repeat input values. Later configuration errors
report `invalid configuration`. Valid files still print `valid` and exit 0.

## Snapshot version 1

Use UTF-8 text with one declaration per line and ASCII whitespace between
fields. Blank lines are ignored. The first nonblank line supplies the version, an
explicit evaluation time and a maximum sample age, both in unsigned seconds.
For example, this complete snapshot uses time 100 and maximum age 10.

```text
wayvex 1 100 10
candidate west route 90 up
candidate deny reject
group pool west
group preferred pool
group safe deny
rule office host office.example preferred
default safe
```

- Candidate, group and rule IDs share one case-sensitive namespace. Use
  ASCII letters, digits, underscores and hyphens. A lone `-` denotes no
  matched rule in the output and is reserved. Forward references are allowed.
- `candidate ID route [TIME up|down]` has at most one synthetic sample.
  Missing samples, ages greater than the maximum and fresh down samples
  give `missing`, `stale` and `down` respectively. Future times are invalid.
  `candidate ID direct` and `candidate ID reject` are explicit terminal
  choices that require no health sample.
- `group ID MEMBER...` lists one or more candidates or groups in priority
  order. Choose the first available member, including on ties. All references
  must exist and the entire graph must be acyclic, even in unused groups.
- `rule ID host NAME GROUP` matches an exact ASCII hostname ignoring case.
  Use dot-separated labels of 1 to 63 letters, digits or interior hyphens,
  up to 253 characters total. `rule ID ip ADDRESS GROUP` matches a parsed
  IPv4 or IPv6 address. A numeric host remains distinct from an IP.
- The first matching rule wins. Only a miss uses the required single
  `default GROUP`, which must resolve to an available choice. If a matched
  group is unavailable, the explanation identifies its first failed leaf.
  Evaluation stops without trying later rules or the default.

## Architecture

One Cargo package provides the `wayvex` library and CLI. File access and
CLI output stay in `src/main.rs`.
The `config` module separates the static graph from the synthetic samples.
The `policy` module validates the graph once. A runtime can reuse that
graph across [health snapshots](docs/specs/health-snapshots.md). Each capture
reads one injected time, checks a complete versioned sample map and computes
group choices for that snapshot. Decisions and traces share those choices.

The v1 CLI supplies revision 1 and the header's evaluation time on each run.
Revisions are internal. Neither module reads the system clock. Linux
executable tests cover both commands. Version 1 has no transports, live
probes or provider integrations.

### Reuse the offline library

From another Rust target, parse a v1 string with `wayvex::Document::parse`,
then call `document.snapshot()` to validate the graph and availability.
Reuse that view with `snapshot.explain(&target)` for each
`wayvex::Target::parse("host", "office.example")` or IP query. Parsing
alone does not validate references or the default. Configuration errors
are redacted by default. Use public IDs and bound lazy trace consumption.

See the [tested example](src/lib.rs) and [phase 2 contract](docs/specs/offline-core.md).
The fixture parser and request codec remain private test modules.

### Replay an outage

Use [health replay](docs/specs/alpha6-health.md) to compare three v2
strategies on the same observations. Run the [example](examples/replay.rs)
from the source root. It makes no connections or live probes.

```sh
cargo run --quiet --frozen --example replay
```

```text
time  first                 explicit a            latency
15    route a               route a               route b
16    route b               unavailable (stale)   route b
17    unavailable (down)    unavailable (down)    unavailable (no-eligible-latency)
18    route a               route a               route a
```

At second 15, the sample for `a` is exactly five seconds old and still
valid. The latency strategy prefers `b` (5 ms versus 20 ms). A second
later, `a` is stale. The `first` strategy switches to `b`. The explicit
selection stays pinned to `a` and reports the failure.

Each frame replaces all samples. At second 17, `a` is down and `b` is
omitted. No strategy falls through to the reject default. At second 18
both recover with equal latency, so declaration order breaks the tie.
The Rust API accepts up to 64 frames.

### Replace an offline configuration

Use [`wayvex::import`](src/import.rs) to validate up to 1 MiB of v1 or
[v2 input](docs/specs/versioned-import.md) in memory. V2 adds suffix and
CIDR matching, explicit member selection, synthetic latency and structural
warnings. The CLI and `Document` still accept v1 only.

For v2, check `ImportError::kind()` first. Only `InvalidReferences` carries
diagnostics. Use the one-based line and field to locate each problem.
When present, `related_line()` points to the original declaration for a
duplicate ID or the declaration of the wrong kind. After a successful
import, check `Imported::warnings()` for unreachable groups and shadowed
rules. Report the fixed labels and locations without logging input text.

Create a `Store` from an `Imported` value. Keep an active handle while
querying its view. A failed replacement preserves the previous configuration.
Existing handles continue to describe their original input even after a
successful replacement. Drop old handles when finished to release that memory.

### Compare staged generations

For explicit activation use [`wayvex::generation`](src/generation.rs).
Create a `Generations` owner, keep its active handle, then stage a second
configuration against that handle. Compare the two before calling
`activate` or `discard` with the same handles. Generation numbers are
local to each owner. Retained handles remain usable after either operation.

Each [scenario](docs/specs/generations.md) supplies one target, time and
complete observation set for both policies. Omitted routes have no sample.
Supply only shared route IDs and omit latency when either input is v1.
The result contains only changed decisions in input order. A failed batch
returns no partial results and never changes active or staged data.

### Manage a policy from a local Rust client

Keep one [`Manager`](src/management.rs) in the trusted host. Give readers
immutable generations. Stage a complete v1 or v2 policy, compare decisions
and explicitly activate or discard it. The manager keeps one checkpoint
for [guarded rollback](docs/specs/alpha8-management.md). A restore gets a
new identity. Refresh readers after every change. This API runs in memory
and does not reconfigure a running proxy.

Run the [offline migration example](examples/migrate.rs) from the source root.

```sh
cargo run --quiet --frozen --example migrate
```

```text
Discarding change in case 0
  rule: office -> tree
Discarding change in case 1
  rule: - -> tree
  group: denied -> allowed
  candidate: stop -> local
  reason: explicit-reject -> explicit-direct
  action: Reject -> Direct
Activated v2 generation 3
Restored v1 generation 4
```

The example shows only changed fields. In case 0, `office.test` still
goes direct but the rule ID changes. In case 1, `lab.office.test` moves
from the default (`-` means no matching rule) to the new suffix rule,
allowing a previously rejected subdomain. The unchanged third case is
omitted. Keep policy IDs within the trusted review team.

The client discards generation 2, checks the corrected
exact rule and activates generation 3. Restoring the reviewed v1 policy
creates a fresh generation and consumes the checkpoint. These three
synthetic cases illustrate a review. Check the full policy before activation
or recovery and ensure the previous policy would not restore revoked access.

## Release checks

Run `wayvex --version` to read the package version compiled into the binary.
It prints only the exact Cargo version and a newline on stdout, with exit 0
and empty stderr. For a trusted local build, pass this value to the release
checker with `--artifact-version` alongside the proposed `--tag`. The version
alone does not establish provenance or release status.

Use Python 3.11+ and a complete Git checkout with current tags for the
[read-only release checks](docs/releases.md).
Run these checks with the frozen Rust suite before merge in Codex Cloud.
On main pushes, GitHub Actions runs the Rust suite and version checks.
These checks never publish.

## Contributing

Keep toolchain updates in the pin file and review any dependency change
with its `Cargo.lock` diff. Run the checks above and include the tested
commit, results and limitations in the handoff. See [AGENTS.md](AGENTS.md)
for review gates and [LICENSE](LICENSE) for MPL-2.0 terms.

### Coordinate offline changes

One lead owns scope, progress, integration and delivery, even solo. Before
coding, pin the base SHA and one spec revision in a worktree-local ignored
record or an authorized issue or PR. Share only sanitized handoffs when
authorized. For material features use [project specs](docs/specs/) to record
the problem, non-goals, constraints, interfaces, failure behavior, decisions
and observable tests with stable acceptance IDs. Small edits can use task criteria alone.
Escalate unresolved scope, risk or permission decisions to the Owner.

Choose complexity separately from [risk and review gates](AGENTS.md).
Reassess both when scope changes. A one-line CI trust fix can be C0/R3.

| Complexity | Execution |
| --- | --- |
| C0 · single edit | Lead works solo and checks the result. |
| C1 · bounded module | Lead may delegate a focused investigation or test. |
| C2 · several components | Assign one contract owner, then delegate independent work by default. |
| C3 · migration | Order milestones by dependency and delegate ready work within each by default. |

Start with parallel investigation, test design or review where useful.
Bound assignments by available resources and access. If workers are
unavailable or coordination costs outweigh independent work, record why
and sequence eligible tasks. For example, migrate the graph, then snapshot
evaluation, then CLI compatibility. Keep missing reviews or checks pending
and block integration. Distinguish executed work from simulations.

### Assign and integrate

For each task record its ID, owner, worktree, dependencies, allowed writes
(or read-only), acceptance IDs, deliverable, check and status in the task
record. Track ready, active, blocked and verified tasks. Start only when
dependencies are satisfied. Prefer separate worktrees and build directories.
Serialize writes to the same file across all worktrees, including fixtures,
generated files, lockfiles and CI. In a shared checkout only the lead stages
and commits. Protect unrelated edits.

For example, consider a C2/R2 change to [synthetic health](docs/specs/health-snapshots.md).
Agree on H1 (west wins at the age boundary) and H2 (an unavailable match stops
with exit 4, even with a later direct rule). These are example assignments.

| Task and owner | Depends on | Worktree and exclusive writes | Deliverable and check |
| --- | --- | --- | --- |
| T1 config | Agreed spec | config · `src/config.rs` | Freeze `Health` and `Sample` for H1/H2 and check parsing. |
| T2 engine | T1 | engine · `src/policy.rs` | Evaluate one view and test H1/H2 in the module. |
| T3 CLI | T1 | cli · `src/main.rs` | Preserve summary, trace and exit codes for H1/H2. |
| T4 QA | T1 | qa · `tests/cli_policy.rs` | Assert H1/H2 with `office.example` and `down.example` against the combined CLI. |

QA can design tests after T1. Run them after T2 and T3 are integrated.
The lead shares the same contract revision with all workers. If it changes,
pause dependents, resolve the decision, revise the spec and revalidate
affected tasks without silently weakening criteria. Each worker returns the
patch or SHA, scope, commands, results, findings and blockers.

The lead reviews each diff and affected context, integrates in dependency
order and checks the combined candidate against the current base and head.
Before merge, fetch the named main and PR head refs with full history and
all tags. Match their full SHA-256 IDs to the live target and PR. In an
isolated clean Codex Cloud checkout, verify the provisional merge has
exactly those parents in base/head order and its tree matches the clean
merge of those commits. Stop on conflicts or stale refs.

Run every [pinned Rust check](#build-and-verify) and the [release preflight](docs/releases.md#read-only-preflight)
on that tree locally. Record base, head, candidate SHA, tree and results.
Require independent local review of the candidate and passing remote code
and security reviews, subject to the [review fallback](#review-fallback).
Cover this exact change against this base. Check
these identities again before merge. If inputs change, rebuild, retest
and refresh review evidence. No PR Actions run is expected or required.
Block integration on unresolved failures, missing required evidence or
unsatisfied external gates. Record each ID as pass, fail or pending with evidence, tested
revision, reviewer and scope. Include remaining gates and Owner actions
in the handoff. A second pass by the author cannot satisfy independent review.

### Review fallback

Use hosted code and security reviews by default. When a service reports
that it could not execute a review, or a documented outage or unavailable
integration prevents it from starting, replace only that missing review
with an independent local assessment of the same scope. Check the actual
review text, inline threads and required checks. A failed summary alone
does not establish an outage. A pending review, substantive rejection,
unresolved finding or required GitHub check still blocks integration.

Record the PR, execution failure, base and head IDs, candidate and tree,
reviewer, code and security conclusions, test results and remaining risks
in the integration handoff. An independent reviewer may cover both scopes
when qualified. Author self-review and test counts alone are insufficient.
Keep the existing risk-specific reviews, checks and approval requirements.
Repeat verification after any input change. Do not alter branch protections.
When hosted review resumes, use it again. Revert this policy change to
restore mandatory hosted reviews. Release and deployment remain separate.
