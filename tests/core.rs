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
