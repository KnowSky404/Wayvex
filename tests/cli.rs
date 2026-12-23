mod support;

use std::process::{Command, Output};
use support::Fixture;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_wayvex"))
        .args(args)
        .output()
        .expect("run the Wayvex binary")
}

#[test]
fn help_is_consistent() {
    let default = run(&[]);
    assert!(default.status.success());
    assert!(default.stderr.is_empty());
    assert_eq!(default.stdout, include_bytes!("fixtures/help/top.txt"));

    for flag in ["-h", "--help"] {
        let output = run(&[flag]);
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        assert_eq!(output.stdout, default.stdout);
    }
}

#[test]
fn version_reports_only_the_build_version() {
    let output = run(&["--version"]);
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert_eq!(
        output.stdout,
        concat!(env!("CARGO_PKG_VERSION"), "\n").as_bytes()
    );
}

#[test]
fn rejects_unknown_and_extra_arguments_without_echoing_input() {
    for args in [
        vec!["invalid"],
        vec!["--version", "extra"],
        vec!["validate", "file", "--version"],
        vec!["--help", "invalid"],
        vec!["help"],
        vec!["help", "private"],
        vec!["help", "validate", "extra"],
        vec!["help", "explain", "--trace"],
    ] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert_eq!(
            output.stderr,
            b"Unsupported arguments. Try wayvex --help.\n"
        );
    }
}

#[test]
fn command_help_matches_the_offline_contract() {
    for (topic, expected) in [
        (
            "validate",
            &include_bytes!("fixtures/help/validate.txt")[..],
        ),
        ("explain", &include_bytes!("fixtures/help/explain.txt")[..]),
    ] {
        let output = run(&["help", topic]);
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        assert_eq!(output.stdout, expected);
    }
}

#[test]
fn flags_in_file_position_remain_paths() {
    for name in [
        "--help",
        "--version",
        "--summary",
        "--trace",
        "--max-config-bytes",
    ] {
        let fixture = Fixture::new(name, include_bytes!("fixtures/policy.wvx"));
        for (args, expected) in [
            (&["validate", name][..], "valid\n"),
            (
                &["explain", name, "host", "miss.example"][..],
                "rule=- group=safe candidate=deny action=reject reason=default/explicit-reject\n",
            ),
        ] {
            let output = Command::new(env!("CARGO_BIN_EXE_wayvex"))
                .current_dir(fixture.path().parent().unwrap())
                .args(args)
                .output()
                .unwrap();
            assert!(output.status.success());
            assert_eq!(output.stdout, expected.as_bytes());
            assert!(output.stderr.is_empty());
        }
    }
}

#[test]
fn parallel_fixtures_keep_same_named_inputs_separate() {
    let workers: Vec<_> = (0..8u8)
        .map(|id| std::thread::spawn(move || Fixture::new("policy.wvx", [id])))
        .collect();
    let fixtures: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect();
    for (id, fixture) in fixtures.into_iter().enumerate() {
        let dir = fixture.path().parent().unwrap().to_owned();
        assert_eq!(std::fs::read(fixture.path()).unwrap(), [id as u8]);
        drop(fixture);
        assert!(!dir.try_exists().unwrap());
    }
}

#[test]
fn unwinding_removes_only_the_owned_fixture() {
    let sibling = Fixture::new("policy.wvx", b"keep");
    let fixture = Fixture::new("policy.wvx", b"temporary");
    let dir = fixture.path().parent().unwrap().to_owned();
    let result = std::panic::catch_unwind(move || {
        let _guard = fixture;
        panic!("simulate a failed assertion");
    });
    assert!(result.is_err());
    assert!(!dir.try_exists().unwrap());
    assert_eq!(std::fs::read(sibling.path()).unwrap(), b"keep");
}
