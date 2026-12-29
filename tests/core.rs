use wayvex::{Action, Document, ErrorMode, Target, Visit};

const INPUT: &str = include_str!("fixtures/policy.wvx");
const INVALID: &str = "invalid configuration";

#[test]
fn one_view_distinguishes_host_ip_and_default() {
    let document = Document::parse(INPUT).unwrap();
    let view = document.snapshot().unwrap();
    assert_eq!((view.rule_count(), view.group_count()), (8, 7));

    for (kind, value, rule, candidate, action, reason) in [
        (
            "host",
            "192.0.2.1",
            Some("literal"),
            "local",
            Action::Direct,
            "explicit-direct",
        ),
        (
            "ip",
            "192.0.2.1",
            Some("address"),
            "west",
            Action::Route,
            "fresh-up",
        ),
        (
            "host",
            "none.example",
            None,
            "deny",
            Action::Reject,
            "explicit-reject",
        ),
        (
            "host",
            "down.example",
            Some("offline"),
            "failed",
            Action::Unavailable,
            "down",
        ),
        (
            "ip",
            "2001:db8:0:0::1",
            Some("missing"),
            "absent",
            Action::Unavailable,
            "missing",
        ),
    ] {
        let decision = view.explain(&Target::parse(kind, value).unwrap());
        assert_eq!((decision.rule(), decision.candidate()), (rule, candidate));
        assert_eq!((decision.action(), decision.reason()), (action, reason));
    }
    assert!(Target::parse("host", "a..example").is_err());
    assert!(Target::parse("ip", "office.example").is_err());
    assert!(Target::parse("other", "192.0.2.1").is_err());
}

#[test]
fn interleaved_traces_keep_their_own_choices() {
    let document = Document::parse(INPUT).unwrap();
    let view = document.snapshot().unwrap();
    let office = view.explain(&Target::parse("host", "OFFICE.example").unwrap());
    assert_eq!(office.rule(), Some("office"));
    assert_eq!(office.group(), "preferred");
    let mut visits = office.trace();
    assert_eq!(visits.next(), Some((0, "preferred", Visit::Group)));

    let stale = view.explain(&Target::parse("host", "stale.example").unwrap());
    assert_eq!(stale.action(), Action::Unavailable);
    assert_eq!(stale.reason(), "stale");
    assert_eq!(stale.trace().next(), Some((0, "expired", Visit::Group)));

    let skipped = |reason| Visit::Candidate {
        selected: false,
        reason,
    };
    assert_eq!(
        visits.take(5).collect::<Vec<_>>(),
        [
            (1, "absent", skipped("missing")),
            (1, "pool", Visit::Group),
            (2, "old", skipped("stale")),
            (
                2,
                "west",
                Visit::Candidate {
                    selected: true,
                    reason: "fresh-up"
                }
            ),
        ]
    );
}

#[test]
fn error_detail_is_explicit_and_survives_graph_validation() {
    let header = "\r\nwayvex 1 PRIVATE 1\r\n";
    assert_eq!(Document::parse(header).err().unwrap(), INVALID);
    assert_eq!(
        Document::parse_with_errors(header, ErrorMode::Header)
            .err()
            .unwrap(),
        "line 2: field NOW: expected unsigned seconds"
    );
    let duplicate = "wayvex 1 1 0\ncandidate PRIVATE direct\ncandidate PRIVATE reject";
    let bad_ref = "wayvex 1 1 0\ngroup safe PRIVATE\ndefault safe";
    for mode in [ErrorMode::Header, ErrorMode::Redacted] {
        assert_eq!(
            Document::parse_with_errors(duplicate, mode).err().unwrap(),
            INVALID
        );
        let document = Document::parse_with_errors(bad_ref, mode).unwrap();
        assert_eq!(document.snapshot().err().unwrap(), INVALID);
    }
    let legacy = Document::parse_with_errors(bad_ref, ErrorMode::Legacy).unwrap();
    assert_eq!(legacy.snapshot().err().unwrap(), "unknown member PRIVATE");
}

#[test]
fn invalid_global_state_prevents_a_view_even_for_healthy_matches() {
    for input in [
        include_str!("fixtures/cycle.wvx").to_owned(),
        INPUT.replace("default safe", "default outage"),
    ] {
        let document = Document::parse(&input).unwrap();
        assert_eq!(document.snapshot().err().unwrap(), INVALID);
    }
}

#[test]
fn declaration_arity_preserves_the_first_v1_error() {
    for (line, reason) in [
        ("default", "incomplete declaration"),
        ("default -", "duplicate default"),
        ("default - extra", "invalid ID"),
        ("default PRIVATE extra", "duplicate ID PRIVATE"),
        ("default other extra", "invalid declaration"),
        ("group empty", "empty group empty"),
        ("candidate c route 2 up extra", "invalid candidate"),
        ("candidate c route 2 up", "future sample"),
        ("rule r ip invalid g extra", "invalid declaration"),
    ] {
        let input = format!("wayvex 1 1 0\ncandidate PRIVATE direct\ndefault g\n{line}");
        assert_eq!(
            Document::parse_with_errors(&input, ErrorMode::Legacy)
                .err()
                .unwrap(),
            format!("line 4: {reason}"),
            "{line}"
        );
        for mode in [ErrorMode::Header, ErrorMode::Redacted] {
            assert_eq!(
                Document::parse_with_errors(&input, mode).err().unwrap(),
                INVALID
            );
        }
    }
}

#[test]
fn long_group_line_keeps_repeated_members_in_trace_order() {
    let pairs = 4096;
    let input = format!(
        "wayvex 1 1 0\r\ncandidate a route\ncandidate b route 1 down\n\
         candidate stop reject\ncandidate later direct\n\
         group\tg\x0c{}stop later\r\ndefault g",
        "a\rb \t".repeat(pairs)
    );
    let document = Document::parse(&input).unwrap();
    let view = document.snapshot().unwrap();
    let decision = view.explain(&Target::parse("host", "miss.example").unwrap());
    assert_eq!(decision.action(), Action::Reject);
    let expected = ["g"]
        .into_iter()
        .chain(["a", "b"].into_iter().cycle().take(2 * pairs))
        .chain(["stop"]);
    assert!(decision.trace().map(|(_, id, _)| id).eq(expected));
}

#[test]
fn nested_trace_repeats_failed_groups_and_stops_at_each_winner() {
    let input = "wayvex 1 1 0\ncandidate off route\ncandidate stop reject\ncandidate later direct\n\
                 \tgroup root \x0c failed\tfailed\rinner later \t\r\n\
                 group failed\x0coff\n\
                 group inner\t off\x0c  stop\t later\x0c\ndefault root";
    let document = Document::parse(input).unwrap();
    let view = document.snapshot().unwrap();
    let decision = view.explain(&Target::parse("host", "miss.example").unwrap());
    assert_eq!(
        (decision.candidate(), decision.action()),
        ("stop", Action::Reject)
    );
    let trace: Vec<_> = decision.trace().map(|(depth, id, _)| (depth, id)).collect();
    assert_eq!(
        trace,
        [
            (0, "root"),
            (1, "failed"),
            (2, "off"),
            (1, "failed"),
            (2, "off"),
            (1, "inner"),
            (2, "off"),
            (2, "stop"),
        ]
    );
}

#[test]
fn unicode_space_stays_in_the_first_unknown_nested_member() {
    let input = "wayvex 1 1 0\ncandidate ok direct\ngroup a nested sibling\n\
                 group nested ok\x0cok\u{a0}ok\tlater\ndefault a";
    let legacy = Document::parse_with_errors(input, ErrorMode::Legacy).unwrap();
    assert_eq!(
        legacy.snapshot().err().unwrap(),
        "unknown member ok\u{a0}ok"
    );
}
