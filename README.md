# Wayvex

Wayvex is a clean-room Rust core for legitimate routing and health monitoring,
independent of Ordo. This first workspace provides only offline command help.
It reads no profiles and performs no network operations.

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

No arguments, `-h` and `--help` print usage and exit 0. Other arguments
produce a diagnostic on stderr and exit 2. The tests in `tests/cli.rs`
exercise the compiled executable. Linux is the initial verification platform.

## Architecture and next steps

One Cargo package keeps the command boundary in `src/main.rs` without
committing to a public library API. Keep argument handling and output there.
Add pure domain modules only as their contracts become clear.

1. Define synthetic health observations and test missing and stale samples
   with an explicit clock input.
2. Specify deterministic route selection over those observations, including
   ties and the case where no route qualifies.

These milestones exclude protocols, sockets, capture, scanning, live profiles,
provider integrations and deployment.

## Contributing

Keep toolchain updates in the pin file and review any dependency change
with its `Cargo.lock` diff. Run the checks above and include the tested
commit, results and limitations in the handoff. See [AGENTS.md](AGENTS.md)
for review gates and [LICENSE](LICENSE) for MPL-2.0 terms.
