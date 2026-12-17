use std::process::{Command, Output};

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
    assert!(String::from_utf8_lossy(&default.stdout).contains("Usage: wayvex [--help]"));

    for flag in ["-h", "--help"] {
        let output = run(&[flag]);
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        assert_eq!(output.stdout, default.stdout);
    }
}

#[test]
fn rejects_unknown_and_extra_arguments_without_echoing_input() {
    for args in [vec!["invalid"], vec!["--help", "invalid"]] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert_eq!(
            output.stderr,
            b"Unsupported arguments. Try wayvex --help.\n"
        );
    }
}
