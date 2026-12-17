# Wayvex

Wayvex is a standalone, headless Rust routing core developed independently
of Ordo. It evaluates local policy snapshots and synthetic health data offline.
Decisions are descriptive only. Wayvex never resolves names, contacts an
endpoint or changes system routes.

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

## Try an offline decision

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
| 0 | Help, valid snapshot or a decision including intentional rejection |
| 2 | Unsupported command or wrong argument count |
| 3 | Unreadable file, invalid snapshot or invalid target |
| 4 | Matched group has no available candidate |

Help (no arguments, `-h` or `--help`), `valid` and decisions go to stdout.
Usage and input errors go to stderr. Try `host down.example` with the
same fixture for exit 4 or validate [cycle.wvx](tests/fixtures/cycle.wvx)
for exit 3.

## Snapshot version 1

Use UTF-8 text with one declaration per line and ASCII whitespace between
fields. Blank lines are ignored. The first line supplies the version, an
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

One Cargo package keeps file access and CLI output in `src/main.rs`.
The `config` module separates the static graph from the synthetic samples.
The `policy` module validates the graph once. A runtime can reuse that
graph across [health snapshots](docs/specs/health-snapshots.md). Each capture
reads one injected time, checks a complete versioned sample map and computes
group choices for that snapshot. Decisions and traces share those choices.

The v1 CLI supplies revision 1 and the header's evaluation time on each run.
Revisions are internal. Neither module reads the system clock. Linux
executable tests cover both commands. Version 1 has no transports, live
probes or provider integrations.

## Release checks

The CLI version comes from `Cargo.toml`. Use Python 3.11+ and a complete
Git checkout with current tags for the [read-only release checks](docs/releases.md).
These checks run in CI alongside the frozen Rust suite. They never publish.

## Contributing

Keep toolchain updates in the pin file and review any dependency change
with its `Cargo.lock` diff. Run the checks above and include the tested
commit, results and limitations in the handoff. See [AGENTS.md](AGENTS.md)
for review gates and [LICENSE](LICENSE) for MPL-2.0 terms.
