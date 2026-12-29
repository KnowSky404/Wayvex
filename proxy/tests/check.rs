#[path = "../../tests/support/mod.rs"]
mod support;

use std::{path::Path, process::Command};
use support::Fixture;

const DIRECT: &str = "proxy 1\nlisten http 127.0.0.1:1080\nallow 127.0.0.1:18080\ndefault direct\n";
const VALID: &[u8] = b"valid proxy configuration\n";
const INVALID: &[u8] = b"invalid proxy configuration\n";

fn assert_cli(dir: &Path, args: &[&str], code: i32, stdout: &[u8], stderr: &[u8]) {
    let output = Command::new(env!("CARGO_BIN_EXE_wayvex"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(code));
    assert_eq!(output.stdout, stdout);
    assert_eq!(output.stderr, stderr);
}

#[test]
fn check_accepts_a_literal_file_argument_and_dns_grants() {
    let dns = "proxy 1\nlisten mixed 127.0.0.1:1080\nresolver 127.0.0.1:15353\n\
               allow origin.test:18080 dns A 127.0.0.2 127.0.0.3\n\
               allow other.test:18080 dns AAAA ::1\n\
               outlet chosen socks5 127.0.0.1:18081\ndefault via chosen\n";
    for (file, config) in [("--help", DIRECT), ("private.conf", dns)] {
        let fixture = Fixture::new(file, config);
        let dir = fixture.path().parent().unwrap();
        assert_cli(dir, &["check", file], 0, VALID, b"");
    }
}

#[test]
fn check_accepts_a_valid_policy_even_when_it_denies_every_target() {
    let policy = Fixture::new(
        "policy.wvx",
        "wayvex 1 100 10\ncandidate a reject\ngroup g a\ndefault g\n",
    );
    // Each fixture owns a separate directory. Keep the reference relative
    // even if the build path contains whitespace.
    let path = policy
        .path()
        .strip_prefix(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let config = DIRECT.replace("default direct", &format!("policy ../{}", path.display()));
    let fixture = Fixture::new("proxy.conf", config);
    // Resolve the policy beside the configuration, independent of cwd.
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let file = fixture.path().strip_prefix(root).unwrap().to_str().unwrap();
    assert_cli(root, &["check", file], 0, VALID, b"");
}

#[test]
fn check_and_serve_reject_wrong_argument_counts_without_echoing_input() {
    for command in ["check", "serve"] {
        let usage = format!("Usage: wayvex {command} FILE\n");
        for args in [&[command][..], &[command, "private.conf", "private-arg"]] {
            assert_cli(Path::new("."), args, 2, b"", usage.as_bytes());
        }
    }
}

#[test]
fn check_and_serve_redact_load_failures() {
    for config in [
        DIRECT.replace("default direct", "policy private.wvx"),
        DIRECT.replace(
            "http 127.0.0.1:1080",
            "socks5 127.0.0.1:1080 auth rfc1929 private.txt",
        ),
        DIRECT.replace("127.0.0.1:18080", "private.test:18080 dns A 127.0.0.2"),
        DIRECT.replace("default direct", "default via private-outlet"),
        "x".repeat(65537),
    ] {
        let fixture = Fixture::new("private.conf", config);
        let dir = fixture.path().parent().unwrap();
        for command in ["check", "serve"] {
            assert_cli(dir, &[command, "private.conf"], 3, b"", INVALID);
        }
    }
    let fixture = Fixture::new("other.conf", b"");
    let dir = fixture.path().parent().unwrap();
    for command in ["check", "serve"] {
        assert_cli(dir, &[command, "missing.conf"], 3, b"", INVALID);
    }
}
