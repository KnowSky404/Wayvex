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
fn command_help_shows_only_applicable_options_in_order() {
    for (topic, usage, excluded) in [
        (
            "validate",
            "validate FILE [--diagnostics] [--max-config-bytes N]",
            "--trace",
        ),
        (
            "explain",
            "explain FILE host NAME [--trace] [--max-config-bytes N]",
            "--diagnostics",
        ),
    ] {
        let output = run(&["help", topic]);
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        let help = String::from_utf8(output.stdout).unwrap();
        assert!(help.starts_with(&format!("Usage: wayvex {usage}\n")));
        assert!(help.contains("1 through 67108864 bytes"));
        assert!(!help.contains(excluded));
        assert_eq!(help.contains("--summary"), topic == "validate");
        if topic == "explain" {
            assert!(help.contains("explain FILE ip ADDRESS [--trace] [--max-config-bytes N]"));
        }
    }
}

#[test]
fn help_flag_in_file_position_remains_a_path() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("help-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("--help");
    std::fs::write(&file, include_bytes!("fixtures/policy.wvx")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_wayvex"))
        .current_dir(&dir)
        .args(["validate", "--help"])
        .output()
        .unwrap();
    std::fs::remove_file(file).unwrap();
    std::fs::remove_dir(dir).unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"valid\n");
    assert!(output.stderr.is_empty());
}
