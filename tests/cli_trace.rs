use std::{fmt::Write as _, fs, io::Write as _, process, thread};

fn explain(input: &str, trace: bool, code: i32) -> String {
    let path = std::env::temp_dir().join(format!(
        "wayvex-{}-{:?}.wvx",
        process::id(),
        thread::current().id()
    ));
    fs::File::create_new(&path)
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let mut command = process::Command::new(env!("CARGO_BIN_EXE_wayvex"));
    command.arg("explain").arg(&path).args(["host", "x"]);
    if trace {
        command.arg("--trace");
    }
    let output = command.output().unwrap();
    fs::remove_file(path).unwrap();
    assert_eq!(output.status.code(), Some(code));
    if code == 3 {
        assert!(output.stdout.is_empty());
        return String::from_utf8(output.stderr).unwrap();
    }
    assert!(output.stderr.is_empty());
    String::from_utf8(output.stdout).unwrap()
}

fn check_both(input: &str, code: i32, summary: &str, events: &str) {
    assert_eq!(explain(input, false, code), summary);
    assert_eq!(explain(input, true, code), format!("{summary}{events}"));
}

#[test]
fn invalid_references_and_unusable_defaults_produce_no_trace() {
    for body in [
        "default private!\u{1b}[31m",
        "group unused private!\u{1b}[31m\ndefault safe",
        "candidate absent route\ngroup bad absent\ndefault bad",
        "candidate future route 101 up\ndefault safe",
    ] {
        let input = format!("wayvex 1 100 10\ncandidate deny reject\ngroup safe deny\n{body}");
        assert_eq!(explain(&input, true, 3), "invalid configuration\n");
    }
}

#[test]
fn shared_unavailable_group_returns_to_parent_in_order() {
    let input = "wayvex 1 100 10
candidate old route 89 down
candidate ok direct
group failed old
group root failed failed ok
default root";
    check_both(
        input,
        0,
        "rule=- group=root candidate=ok action=direct reason=default/explicit-direct\n",
        "trace rule=- source=default
trace depth=0 group=root
trace depth=1 group=failed
trace depth=2 candidate=old status=skipped reason=stale
trace depth=1 group=failed
trace depth=2 candidate=old status=skipped reason=stale
trace depth=1 candidate=ok status=selected reason=explicit-direct\n",
    );
}

#[test]
fn truncates_only_when_an_event_is_omitted() {
    for count in [60, 61, 62, 10_000] {
        let input = format!(
            "wayvex 1 100 10
candidate m route
candidate ok route 90 up
group g {}ok
default g",
            "m ".repeat(count)
        );
        let mut events = String::from("trace rule=- source=default\ntrace depth=0 group=g\n");
        events.push_str(
            &"trace depth=1 candidate=m status=skipped reason=missing\n".repeat(count.min(62)),
        );
        events.push_str(if count <= 61 {
            "trace depth=1 candidate=ok status=selected reason=fresh-up\n"
        } else {
            "trace truncated\n"
        });
        check_both(
            &input,
            0,
            "rule=- group=g candidate=ok action=route reason=default/fresh-up\n",
            &events,
        );
    }
}

#[test]
fn id_limit_preserves_the_complete_summary() {
    for len in [64, 65] {
        let id = "a".repeat(len);
        let input = format!("wayvex 1 1 1\ncandidate {id} direct\ngroup g {id}\ndefault g");
        let last = if len == 64 {
            format!("trace depth=1 candidate={id} status=selected reason=explicit-direct\n")
        } else {
            "trace truncated\n".to_owned()
        };
        check_both(
            &input,
            0,
            &format!(
                "rule=- group=g candidate={id} action=direct reason=default/explicit-direct\n"
            ),
            &format!("trace rule=- source=default\ntrace depth=0 group=g\n{last}"),
        );
    }
}

#[test]
fn long_rule_truncates_before_the_first_event() {
    let rule = "r".repeat(65);
    let input =
        format!("wayvex 1 1 1\ncandidate ok direct\ngroup g ok\nrule {rule} host x g\ndefault g");
    check_both(
        &input,
        0,
        &format!(
            "rule={rule} group=g candidate=ok action=direct reason=first-match/explicit-direct\n"
        ),
        "trace truncated\n",
    );
}

#[test]
fn ten_thousand_groups_with_shared_failures_stay_fail_closed() {
    let mut input = String::from(
        "wayvex 1 1 1
candidate failed route 1 down
candidate ok direct
group safe ok
rule match host x g0
default safe
",
    );
    // An eager expansion would visit exponentially many paths.
    for i in 0..9_999 {
        writeln!(input, "group g{i} g{next} g{next}", next = i + 1).unwrap();
    }
    input.push_str("group g9999 failed");
    let mut events = String::from("trace rule=match source=first-match\n");
    for i in 0..63 {
        writeln!(events, "trace depth={i} group=g{i}").unwrap();
    }
    events.push_str("trace truncated\n");
    check_both(
        &input,
        4,
        "rule=match group=g0 candidate=failed action=unavailable reason=first-match/down\n",
        &events,
    );
}

#[test]
fn compact_errors_survive_the_graph_and_snapshot_split() {
    for (body, expected) in [
        ("candidate bad route 101 up", "line 2: future sample\n"),
        ("default absent", "unknown group absent\n"),
        (
            "candidate a route 89 up\ngroup g a\ndefault g",
            "unusable default g: a is stale\n",
        ),
    ] {
        let input = format!("wayvex 1 100 10\n{body}");
        assert_eq!(explain(&input, false, 3), expected);
        assert_eq!(explain(&input, true, 3), "invalid configuration\n");
    }
}
