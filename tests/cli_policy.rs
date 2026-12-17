use std::process::Command;

const POLICY: &str = "tests/fixtures/policy.wvx";

fn check(args: &[&str], code: i32, expected: &str) {
    let output = Command::new(env!("CARGO_BIN_EXE_wayvex"))
        .args(args)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(code), "{args:?}: {output:?}");
    let (message, empty) = if code == 3 {
        (output.stderr, output.stdout)
    } else {
        (output.stdout, output.stderr)
    };
    assert!(empty.is_empty());
    assert_eq!(String::from_utf8(message).unwrap(), format!("{expected}\n"));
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
