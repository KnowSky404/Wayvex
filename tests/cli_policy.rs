use std::process::Command;

const POLICY: &str = "tests/fixtures/policy.wvx";

fn check(args: &[&str], code: i32, expected: &str) {
    let output = Command::new(env!("CARGO_BIN_EXE_wayvex"))
        .args(args)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(code), "{args:?}: {output:?}");
    let (message, empty) = if matches!(code, 2 | 3) {
        (output.stderr, output.stdout)
    } else {
        (output.stdout, output.stderr)
    };
    assert!(empty.is_empty());
    assert_eq!(String::from_utf8(message).unwrap(), format!("{expected}\n"));
}

#[test]
fn hostname_limits_apply_to_rules_and_targets() {
    use std::{fs, io::Write};

    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("hostname-{}.wvx", std::process::id()));
    let file = path.to_str().unwrap();
    let write_rule = |host: &str| {
        let mut fixture = fs::File::create_new(&path).unwrap();
        writeln!(fixture, "wayvex 1 100 10").unwrap();
        writeln!(fixture, "rule exact host {host} safe").unwrap();
        writeln!(
            fixture,
            "candidate deny reject\ngroup safe deny\ndefault safe"
        )
        .unwrap();
    };

    // Vary the total length while keeping every label within 63 characters.
    let part = "a".repeat(60);
    let total = |n| format!("{part}.{part}.{part}.{}.example", "b".repeat(n));
    let label = |n| format!("{}.example", "a".repeat(n));
    assert_eq!(total(62).len(), 253);
    assert_eq!(total(63).len(), 254);

    for (valid, invalid) in [(label(63), label(64)), (total(62), total(63))] {
        write_rule(&valid);
        check(&["validate", file], 0, "valid");
        check(
            &["explain", file, "host", &valid.to_ascii_uppercase()],
            0,
            "rule=exact group=safe candidate=deny action=reject reason=first-match/explicit-reject",
        );
        check(&["explain", file, "host", &invalid], 3, "invalid host name");
        fs::remove_file(&path).unwrap();

        write_rule(&invalid);
        check(&["validate", file], 3, "line 2: invalid host name");
        fs::remove_file(&path).unwrap();
    }
}

#[test]
fn unsigned_time_limits_preserve_freshness_and_reject_overflow() {
    use std::{fs, io::Write};

    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("time-{}.wvx", std::process::id()));
    let file = path.to_str().unwrap();
    let write_snapshot = |now: u128, age: u128, at: u128| {
        let mut fixture = fs::File::create_new(&path).unwrap();
        writeln!(fixture, "wayvex 1 {now} {age}").unwrap();
        writeln!(fixture, "candidate edge route {at} up").unwrap();
        writeln!(fixture, "group pool edge\nrule hit host time.example pool").unwrap();
        writeln!(
            fixture,
            "candidate deny reject\ngroup safe deny\ndefault safe"
        )
        .unwrap();
    };

    // Use a wider type only to render out-of-range decimal inputs.
    let max = u128::from(u64::MAX);
    let explain = ["explain", file, "host", "time.example"];
    let fresh = "rule=hit group=pool candidate=edge action=route reason=first-match/fresh-up";
    let stale = "rule=hit group=pool candidate=edge action=unavailable reason=first-match/stale";
    for (age, at, code, decision) in [
        (0, max, 0, fresh),
        (10, max - 1, 0, fresh),
        (10, max - 10, 0, fresh),
        (10, max - 11, 4, stale),
        (max, 0, 0, fresh),
        (max - 1, 0, 4, stale),
    ] {
        write_snapshot(max, age, at);
        check(&["validate", file], 0, "valid");
        check(&explain, code, decision);
        fs::remove_file(&path).unwrap();
    }

    for (now, at, message) in [
        (max + 1, max, "expected unsigned seconds"),
        (max, max + 1, "line 2: expected unsigned seconds"),
        (max - 1, max, "line 2: future sample"),
    ] {
        write_snapshot(now, 10, at);
        check(&["validate", file], 3, message);
        check(&explain, 3, message);
        fs::remove_file(&path).unwrap();
    }
}

#[test]
fn validates_the_entire_graph() {
    check(&["validate", POLICY], 0, "valid");
    check(
        &["validate", "tests/fixtures/cycle.wvx"],
        3,
        "group cycle at a",
    );
    check(
        &["explain", "tests/fixtures/cycle.wvx", "host", "a"],
        3,
        "group cycle at a",
    );
    check(
        &["explain", POLICY, "ip", "office.example"],
        3,
        "invalid IP address",
    );
    check(&["explain", POLICY, "host", "a..b"], 3, "invalid host name");
}

#[test]
fn first_match_and_member_order_win_even_at_the_freshness_boundary() {
    for _ in 0..2 {
        check(
            &["explain", POLICY, "host", "Office.EXAMPLE"],
            0,
            "rule=office group=preferred candidate=west action=route reason=first-match/fresh-up",
        );
    }
}

#[test]
fn host_and_address_are_distinct_and_only_a_miss_uses_default() {
    check(
        &["explain", POLICY, "host", "192.0.2.1"],
        0,
        "rule=literal group=bypass candidate=local action=direct reason=first-match/explicit-direct",
    );
    check(
        &["explain", POLICY, "ip", "192.0.2.1"],
        0,
        "rule=address group=preferred candidate=west action=route reason=first-match/fresh-up",
    );
    check(
        &["explain", POLICY, "host", "other.example"],
        0,
        "rule=- group=safe candidate=deny action=reject reason=default/explicit-reject",
    );
}

#[test]
fn unavailable_stops_evaluation_without_direct_or_default() {
    check(
        &["explain", POLICY, "host", "down.example"],
        4,
        "rule=offline group=outage candidate=failed action=unavailable reason=first-match/down",
    );
    check(
        &["explain", POLICY, "host", "stale.example"],
        4,
        "rule=stale group=expired candidate=old action=unavailable reason=first-match/stale",
    );
    check(
        &["explain", POLICY, "ip", "2001:0db8:0:0::1"],
        4,
        "rule=missing group=unknown candidate=absent action=unavailable reason=first-match/missing",
    );
}

#[test]
fn trace_follows_only_the_examined_prefix_in_member_order() {
    for _ in 0..2 {
        check(
            &["explain", POLICY, "host", "Office.EXAMPLE", "--trace"],
            0,
            "rule=office group=preferred candidate=west action=route reason=first-match/fresh-up
trace rule=office source=first-match
trace depth=0 group=preferred
trace depth=1 candidate=absent status=skipped reason=missing
trace depth=1 group=pool
trace depth=2 candidate=old status=skipped reason=stale
trace depth=2 candidate=west status=selected reason=fresh-up",
        );
    }
}

#[test]
fn trace_distinguishes_default_direct_and_failed_match() {
    check(
        &["explain", POLICY, "ip", "192.0.2.2", "--trace"],
        0,
        "rule=- group=safe candidate=deny action=reject reason=default/explicit-reject
trace rule=- source=default
trace depth=0 group=safe
trace depth=1 candidate=deny status=selected reason=explicit-reject",
    );
    check(
        &["explain", POLICY, "host", "192.0.2.1", "--trace"],
        0,
        "rule=literal group=bypass candidate=local action=direct reason=first-match/explicit-direct
trace rule=literal source=first-match
trace depth=0 group=bypass
trace depth=1 candidate=local status=selected reason=explicit-direct",
    );
    check(
        &["explain", POLICY, "host", "down.example", "--trace"],
        4,
        "rule=offline group=outage candidate=failed action=unavailable reason=first-match/down
trace rule=offline source=first-match
trace depth=0 group=outage
trace depth=1 candidate=failed status=skipped reason=down
trace depth=1 candidate=absent status=skipped reason=missing",
    );
}

#[test]
fn trace_rejects_invalid_invocations_without_echoing_input() {
    for args in [
        vec!["validate", POLICY, "--trace"],
        vec!["explain", POLICY, "host", "x", "--trace", "--trace"],
        vec!["explain", POLICY, "host", "x", "private!"],
    ] {
        check(&args, 2, "Unsupported arguments. Try wayvex --help.");
    }
    check(
        &["explain", POLICY, "host", "private!", "--trace"],
        3,
        "invalid host name",
    );
    check(
        &[
            "explain",
            "tests/fixtures/cycle.wvx",
            "host",
            "x",
            "--trace",
        ],
        3,
        "invalid configuration",
    );
}

#[test]
fn header_diagnostics_locate_fields_without_disclosing_values() {
    use std::{fs, io::Write};

    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("header-{}.wvx", std::process::id()));
    let file = path.to_str().unwrap();
    let shape = "expected wayvex 1 NOW MAX_AGE";
    let seconds = "expected unsigned seconds";
    let write = |input: &str| {
        fs::File::create_new(&path)
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
    };
    for (header, line, field, legacy) in [
        ("", 1, "HEADER", "missing header"),
        ("private\x1b[31m 1 100 10", 3, "MAGIC", shape),
        ("wayvex", 3, "VERSION", shape),
        ("wayvex private 100 10", 3, "VERSION", shape),
        ("wayvex 1", 3, "NOW", shape),
        ("wayvex 1 100", 3, "MAX_AGE", shape),
        ("wayvex 1 100 10 private", 3, "EXTRA", shape),
        ("wayvex 1 private -1", 3, "NOW", seconds),
        ("wayvex 1 100 18446744073709551616", 3, "MAX_AGE", seconds),
        ("wayvex 1 100 private\x1b[31m", 3, "MAX_AGE", seconds),
    ] {
        write(&format!("\r\n \t\r\n{header}\r\n"));
        check(&["validate", file], 3, legacy);
        check(
            &["validate", file, "--diagnostics"],
            3,
            &format!("line {line}: field {field}: {legacy}"),
        );
        check(
            &["explain", file, "host", "x", "--trace"],
            3,
            "invalid configuration",
        );
        fs::remove_file(&path).unwrap();
    }

    // A valid header must not expose a later duplicate ID or invalid reference.
    for body in [
        "candidate private direct\ncandidate private reject",
        "default private",
    ] {
        write(&format!("wayvex 1 100 10\n{body}"));
        check(
            &["validate", file, "--diagnostics"],
            3,
            "invalid configuration",
        );
        fs::remove_file(&path).unwrap();
    }
}

#[test]
fn diagnostics_still_validate_the_graph_and_reject_unsupported_options() {
    check(&["validate", POLICY, "--diagnostics"], 0, "valid");
    check(
        &["validate", "tests/fixtures/cycle.wvx", "--diagnostics"],
        3,
        "invalid configuration",
    );
    for args in [
        vec!["validate", POLICY, "--diagnostics", "--diagnostics"],
        vec!["validate", POLICY, "--trace"],
        vec!["explain", POLICY, "host", "x", "--diagnostics"],
    ] {
        check(&args, 2, "Unsupported arguments. Try wayvex --help.");
    }
}

#[test]
fn byte_limit_is_explicit_and_inclusive() {
    use std::io::Write;

    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("size-{}.wvx", std::process::id()));
    let file = path.to_str().unwrap();
    let mut bytes = include_bytes!("fixtures/policy.wvx").to_vec();
    bytes.resize(1_048_577, b' ');
    let mut fixture = std::fs::File::create_new(&path).unwrap();
    fixture.write_all(&bytes).unwrap();
    drop(fixture);

    for limit in ["1048578", "67108864"] {
        check(&["validate", file, "--max-config-bytes", limit], 0, "valid");
    }
    let error = "cannot read configuration: configuration exceeds byte limit";
    for args in [
        vec!["validate", file],
        vec!["validate", file, "--diagnostics"],
        vec!["explain", file, "host", "office.example"],
        vec!["explain", file, "host", "office.example", "--trace"],
    ] {
        let run = |extra: &[&str]| {
            Command::new(env!("CARGO_BIN_EXE_wayvex"))
                .args(&args)
                .args(extra)
                .output()
                .unwrap()
        };
        let original = run(&[]);
        assert!(original.status.success());
        assert_eq!(run(&["--max-config-bytes", "1048577"]), original);
        let limited = run(&["--max-config-bytes", "1048576"]);
        assert_eq!(limited.status.code(), Some(3));
        assert!(limited.stdout.is_empty());
        assert_eq!(limited.stderr, format!("{error}\n").as_bytes());
    }
    std::fs::remove_file(path).unwrap();
    check(&["validate", POLICY, "--max-config-bytes", "1"], 3, error);
}

#[test]
fn invalid_utf8_is_private_and_size_errors_take_precedence() {
    use std::{fs, io::Write};

    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("utf8-{}.wvx", std::process::id()));
    let file = path.to_str().unwrap();
    let mut bytes = include_bytes!("fixtures/policy.wvx").to_vec();
    let valid_prefix = bytes.len().to_string();
    bytes.extend_from_slice(b"\xffprivate\n");
    let exact = bytes.len().to_string();
    let one_short = (bytes.len() - 1).to_string();
    fs::File::create_new(&path)
        .unwrap()
        .write_all(&bytes)
        .unwrap();

    let oversized = "cannot read configuration: configuration exceeds byte limit";
    for args in [
        &["validate", file][..],
        &["validate", file, "--diagnostics"],
        &["validate", file, "--summary"],
        &["explain", file, "host", "office.example"],
        &["explain", file, "host", "office.example", "--trace"],
    ] {
        check(
            args,
            3,
            "cannot read configuration: stream did not contain valid UTF-8",
        );
        for (limit, expected) in [
            (&exact, "cannot read configuration: invalid UTF-8"),
            // Invalid byte inside the cap, then as the first byte beyond it.
            (&one_short, oversized),
            (&valid_prefix, oversized),
        ] {
            let mut limited = args.to_vec();
            limited.extend(["--max-config-bytes", limit.as_str()]);
            check(&limited, 3, expected);
        }
    }
    fs::remove_file(path).unwrap();
}

#[test]
fn invalid_byte_limits_are_usage_errors() {
    let flag = "--max-config-bytes";
    let usage = "Unsupported arguments. Try wayvex --help.";
    for value in [
        "",
        "0",
        "-1",
        "+1",
        " 1",
        "1k",
        "67108865",
        "18446744073709551616",
    ] {
        check(&["validate", POLICY, flag, value], 2, usage);
    }
    for args in [
        vec!["validate", POLICY, flag],
        vec!["validate", POLICY, flag, "1", flag, "2"],
        vec!["validate", POLICY, flag, "1", "--diagnostics"],
        vec![
            "explain", POLICY, "host", "a", "--trace", flag, "1", "extra",
        ],
    ] {
        check(&args, 2, usage);
    }
}

#[test]
fn summary_counts_declarations_only_after_full_validation() {
    use std::io::Write;

    check(
        &[
            "validate",
            POLICY,
            "--summary",
            "--max-config-bytes",
            "1024",
        ],
        0,
        "rules=8 groups=7",
    );
    check(
        &["validate", "tests/fixtures/cycle.wvx", "--summary"],
        3,
        "invalid configuration",
    );
    check(
        &["validate", POLICY, "--summary", "--max-config-bytes", "1"],
        3,
        "cannot read configuration: configuration exceeds byte limit",
    );

    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("summary-{}.wvx", std::process::id()));
    for (body, code, message) in [
        (
            "candidate local direct\ngroup safe local\ngroup unused local\ndefault safe",
            0,
            "rules=0 groups=2",
        ),
        (
            "candidate private direct\ncandidate private reject",
            3,
            "invalid configuration",
        ),
        (
            "candidate private route\ngroup pool private\ndefault pool",
            3,
            "invalid configuration",
        ),
    ] {
        let mut file = std::fs::File::create_new(&path).unwrap();
        writeln!(file, "wayvex 1 100 10\n{body}").unwrap();
        drop(file);
        check(
            &["validate", path.to_str().unwrap(), "--summary"],
            code,
            message,
        );
        std::fs::remove_file(&path).unwrap();
    }
}

#[test]
fn summary_is_a_validate_only_mode() {
    for args in [
        vec!["validate", POLICY, "--summary", "--summary"],
        vec!["validate", POLICY, "--summary", "--diagnostics"],
        vec!["validate", POLICY, "--diagnostics", "--summary"],
        vec![
            "validate",
            POLICY,
            "--max-config-bytes",
            "1024",
            "--summary",
        ],
        vec!["explain", POLICY, "host", "office.example", "--summary"],
    ] {
        check(&args, 2, "Unsupported arguments. Try wayvex --help.");
    }
}
