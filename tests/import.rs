//! B05 acceptance through the public library boundary only.

use std::fmt::Write;
use std::sync::Arc;
use wayvex::Action::{Direct, Reject, Route, Unavailable};
use wayvex::import::ErrorKind::*;
use wayvex::import::Severity::{Error, Warning};
use wayvex::import::{
    Diagnostic, ErrorKind, ImportError, Imported, Severity, Store, Version, View,
};
use wayvex::{Action, Document, ErrorMode, Target};

const MAX_BYTES: usize = 1_048_576;
const V1: &str = "wayvex 1 100 10\ncandidate local direct\ngroup home local\ndefault home\n";
const BASE: &str = "wayvex 2 100 10\ncandidate a direct\ngroup g first a\ndefault g\n";
const FIXTURE: &str = "wayvex 2 100 10
candidate a route 90 up 4
candidate b route 100 up 0
candidate deny reject
group pool latency a b
group safe explicit deny deny
rule broad suffix example pool
rule narrow host test.example safe
default safe
";

fn parse(text: &str) -> Imported {
    Imported::parse(text.as_bytes()).unwrap()
}

fn rejected(bytes: impl AsRef<[u8]>, kind: ErrorKind) -> ImportError {
    let error = Imported::parse(bytes.as_ref()).err().unwrap();
    assert_eq!(error.kind(), kind);
    assert_eq!(error.diagnostics().is_empty(), kind != InvalidReferences);
    assert!(error.diagnostics().iter().all(|d| d.severity() == Error));
    error
}

type Details = (Severity, &'static str, usize, &'static str, Option<usize>);

fn details(d: &Diagnostic) -> Details {
    (
        d.severity(),
        d.code(),
        d.line(),
        d.field(),
        d.related_line(),
    )
}

fn check(
    view: &View<'_>,
    kind: &str,
    value: &str,
    expected: (Option<&str>, &str, Option<&str>, Action, &str),
) {
    let target = Target::parse(kind, value).unwrap();
    let result = view.explain(&target);
    assert_eq!(
        (
            result.rule(),
            result.group(),
            result.candidate(),
            result.action(),
            result.reason()
        ),
        expected
    );
}

// B05.1
#[test]
fn v1_import_matches_legacy_decisions_without_applying_v2_limits_or_warnings() {
    let mut deep = String::from("wayvex 1 0100 10\ncandidate a direct\ngroup g0 a a\n");
    for i in 1..=1100 {
        writeln!(deep, "group g{i} g{}", i - 1).unwrap();
    }
    writeln!(deep, "default g1100{}", " ".repeat(16_384)).unwrap();
    for input in [include_str!("fixtures/policy.wvx"), deep.as_str()] {
        let document = Document::parse(input).unwrap();
        let old = document.snapshot().unwrap();
        let imported = parse(input);
        assert_eq!(imported.version(), Version::V1);
        assert!(imported.warnings().is_empty());
        let new = imported.view().unwrap();
        for (kind, value) in [
            ("host", "OFFICE.example"),
            ("host", "down.example"),
            ("host", "192.0.2.1"),
            ("ip", "192.0.2.1"),
            ("ip", "2001:db8::1"),
            ("host", "other.example"),
        ] {
            let target = Target::parse(kind, value).unwrap();
            let before = old.explain(&target);
            let after = new.explain(&target);
            assert_eq!(after.rule(), before.rule());
            assert_eq!(after.group(), before.group());
            assert_eq!(after.candidate(), Some(before.candidate()));
            assert_eq!(after.action(), before.action());
            assert_eq!(after.reason(), before.reason());
        }
    }
}

#[test]
fn dispatch_is_literal_and_does_not_retry_another_grammar() {
    for mode in [ErrorMode::Legacy, ErrorMode::Header, ErrorMode::Redacted] {
        assert!(Document::parse_with_errors(FIXTURE, mode).is_err());
    }
    assert!(Document::parse(FIXTURE).is_err());
    let invalid = "wayvex 1 0 0\ngroup safe MARKER\ndefault safe";
    let legacy = Document::parse_with_errors(invalid, ErrorMode::Legacy).unwrap();
    assert_eq!(legacy.snapshot().err().unwrap(), "unknown member MARKER");
    let error = rejected(invalid, InvalidV1);
    assert!(!format!("{error:?}").contains("MARKER"));
    rejected(include_str!("fixtures/cycle.wvx"), InvalidV1);
    rejected("wayvex 1", InvalidV1);
    rejected(FIXTURE.replace("wayvex 2", "wayvex 1"), InvalidV1);
    rejected(V1.replace("wayvex 1", "wayvex 2"), InvalidSyntax);
    for header in ["", " \n\t", "wayvex", "other 2", "\u{feff}wayvex 2"] {
        rejected(header, InvalidHeader);
    }
    for version in ["01", "02", "0", "3", "+2", "v2"] {
        rejected(format!("\t\nwayvex {version}\n{V1}"), UnsupportedVersion);
    }
}

#[test]
fn byte_budget_precedes_utf8_and_header_validation() {
    for version in [V1, FIXTURE] {
        let mut bytes = version.as_bytes().to_vec();
        bytes.resize(MAX_BYTES, b'\n');
        assert!(Imported::parse(&bytes).is_ok());
        bytes.push(b' ');
        rejected(&bytes, TooLarge);
    }
    rejected(vec![0xff; MAX_BYTES + 1], TooLarge);
    rejected(b"wayvex 3\n\xff", InvalidUtf8);
    rejected([0xc0, 0xaf], InvalidUtf8);
}

// B05.2
#[test]
fn physical_lines_include_leading_blanks_and_exclude_only_real_endings() {
    let body = FIXTURE
        .trim_end()
        .replace(' ', "\t ")
        .replace('\n', " \r\n");
    let mixed = format!(" \t\r\n\n{body}");
    let imported = parse(&mixed);
    assert_eq!(imported.warnings().len(), 1);
    assert_eq!(
        details(&imported.warnings()[0]),
        (Warning, "shadowed_rule", 10, "target", Some(9))
    );
    for text in [
        format!("\x0c\n{BASE}"),
        format!("\r {BASE}"),
        format!("{BASE}\r"),
        format!("{BASE}\x7f"),
        format!("{BASE}# comment"),
        format!("{BASE}candidate x direct\\\n"),
        format!("{BASE}candidate x diréct"),
        format!("{BASE}\0"),
    ] {
        rejected(text, InvalidSyntax);
    }
    let line = " ".repeat(16_384);
    for ending in ["", "\n", "\r\n"] {
        parse(&format!("{BASE}{line}{ending}"));
        rejected(format!("{BASE}{line} {ending}"), LimitExceeded);
    }
    rejected(format!("{BASE}{line}\r"), LimitExceeded);
    rejected(format!("wayvex 2 bad\n{line} \n"), LimitExceeded);
}

#[test]
fn grammar_and_ascii_ids_are_checked_at_every_position() {
    for declaration in [
        "wayvex 2 0 0",
        "candidate x direct extra",
        "candidate x route 1",
        "candidate x route 1 up 0 1",
        "candidate x route 1 UP",
        "candidate x unknown",
        "group x other a",
        "group x first",
        "group x explicit a",
        "group x latency",
        "rule x unknown test g",
        "rule x host a..b g",
        "rule x suffix .test g",
        "rule x ip test g",
        "rule x cidr 192.0.2.1/24 g",
        "rule x cidr 2001:db8::/129 g",
        "default",
        "default g extra",
        "coverage 1 2",
    ] {
        rejected(format!("{BASE}{declaration}"), InvalidSyntax);
    }
    for header in ["wayvex 2", "wayvex 2 1", "wayvex 2 1 2 3"] {
        rejected(header, InvalidSyntax);
    }
    let long = "x".repeat(65);
    for id in ["-", "a.b", long.as_str()] {
        for body in [
            format!("candidate {id} direct"),
            format!("group {id} first a"),
            format!("group x first {id}"),
            format!("group x explicit {id} a"),
            format!("rule {id} host test g"),
            format!("rule x host test {id}"),
            format!("default {id}"),
        ] {
            rejected(format!("{BASE}{body}"), InvalidSyntax);
        }
    }
    let id = "A0_-".repeat(16);
    parse(&format!(
        "{BASE}group G explicit {id} {id}\ncandidate {id} reject"
    ));
}

#[test]
fn decimal_numbers_are_canonical_and_do_not_wrap() {
    for number in ["01", "+1", "-0", "18446744073709551616"] {
        for input in [
            format!("wayvex 2 {number} 0"),
            format!("wayvex 2 0 {number}"),
            format!("{BASE}candidate x route {number} up"),
            format!("{BASE}candidate x route 0 up {number}"),
        ] {
            rejected(input, InvalidSyntax);
        }
    }
    let max = u64::MAX;
    let input = parse(&format!(
        "wayvex 2 {max} {max}\ncandidate a route 0 up {max}\ngroup g latency a\ndefault g"
    ));
    check(
        &input.view().unwrap(),
        "host",
        "example",
        (None, "g", Some("a"), Route, "fresh-up"),
    );
    parse(&format!(
        "wayvex 2 {max} 0\ncandidate a route {max} up 0\ngroup g latency a\ndefault g"
    ));
    parse(&format!("{BASE}rule r cidr 192.0.2.0/024 g"));
}

#[test]
fn declaration_and_group_budgets_include_forward_references_and_shared_graphs() {
    let mut body = BASE.to_owned();
    for i in 0..4093 {
        writeln!(body, "candidate c{i} direct").unwrap();
    }
    parse(&body);
    rejected(format!("{body}candidate extra direct"), LimitExceeded);
    rejected(format!("{body}unknown"), LimitExceeded);

    // Every path fails until the outermost fallback. Expanding paths would
    // revisit the same missing observation exponentially many times.
    let mut dag = String::from(
        "wayvex 2 0 0\ndefault root\ncandidate off route\ncandidate on direct\n\
         group root first g1022 on\ngroup g0 first off\ngroup g1 first g0 off\n",
    );
    for i in 2..=1022 {
        writeln!(dag, "group g{i} first g{} g{}", i - 1, i - 2).unwrap();
    }
    let imported = parse(&dag);
    assert!(imported.warnings().is_empty());
    check(
        &imported.view().unwrap(),
        "host",
        "example",
        (None, "root", Some("on"), Direct, "explicit-direct"),
    );
    rejected(format!("{dag}group extra first on"), LimitExceeded);
    rejected(format!("{dag}group"), LimitExceeded);
}

#[test]
fn selectors_are_not_edges_and_member_budgets_precede_id_checks() {
    let mut text = String::from("wayvex 2 0 0\ndefault g0\n");
    let mut members = String::new();
    for i in 0..256 {
        writeln!(text, "candidate c{i} direct").unwrap();
        write!(members, " c{i}").unwrap();
    }
    for strategy in ["first", "explicit c0", "latency"] {
        rejected(
            format!("{text}group g0 {strategy}{members} -"),
            LimitExceeded,
        );
    }
    rejected(
        format!("{text}candidate extra direct\ngroup g0 first{members} extra"),
        LimitExceeded,
    );
    rejected(format!("{text}group g0 unknown{members} -"), InvalidSyntax);
    for i in 0..64 {
        writeln!(text, "group g{i} explicit c0{members}").unwrap();
    }
    let imported = parse(&text);
    assert_eq!(imported.warnings().len(), 63);
    rejected(format!("{text}group more first c0"), LimitExceeded);
    rejected(format!("{text}group more first -"), LimitExceeded);

    let mut missing = String::from("wayvex 2 0 0\ndefault g0\n");
    for i in 0..64 {
        writeln!(missing, "group g{i} first{members}").unwrap();
    }
    let error = rejected(missing, InvalidReferences);
    assert_eq!(error.diagnostics().len(), 16_384);
    for (i, d) in error.diagnostics().iter().enumerate() {
        assert_eq!(
            details(d),
            (Error, "invalid_reference", 3 + i / 256, "member", None)
        );
    }
}

#[test]
fn graph_validation_covers_unused_nodes_and_unselected_edges() {
    for body in [
        "default g",
        "group x first a a",
        "group x first y a y\ngroup y first a",
        "group x explicit a a a",
        "group x explicit a g",
        "group x latency a",
        "group x latency g",
        "group x first y\ngroup y first x",
        "group x explicit a a x",
        "candidate future route 101 down 0",
        "candidate future route 101 up",
    ] {
        rejected(format!("{BASE}{body}"), InvalidGraph);
    }
    rejected(BASE.replace("default g", ""), InvalidGraph);
    rejected(BASE.replace("a direct", "a route"), InvalidGraph);
    rejected(format!("{FIXTURE}group bad first bad"), InvalidGraph);
}

// B05.3
#[test]
fn mixed_order_respects_boundaries_and_never_retries_an_unavailable_match() {
    let imported = parse(&format!(
        "{BASE}candidate off route 90 down 0
candidate deny reject
group blocked explicit off a off
group nested explicit blocked blocked a
group recover first nested deny
rule name host exact.example recover
rule wide suffix EXAMPLE nested
rule bypass host retry.example g
rule v4 cidr 192.0.2.0/24 blocked
rule address ip 192.0.2.1 g
rule literal host 192.0.2.1 recover
rule v6 ip 2001:db8::1 g
rule net cidr 2001:db8::/32 recover"
    ));
    let view = imported.view().unwrap();
    for host in ["example", "Retry.Example", "deep.test.example"] {
        check(
            &view,
            "host",
            host,
            (Some("wide"), "nested", Some("off"), Unavailable, "down"),
        );
    }
    check(
        &view,
        "host",
        "notexample",
        (None, "g", Some("a"), Direct, "explicit-direct"),
    );
    check(
        &view,
        "ip",
        "192.0.2.1",
        (Some("v4"), "blocked", Some("off"), Unavailable, "down"),
    );
    check(
        &view,
        "ip",
        "2001:db8::1",
        (Some("v6"), "g", Some("a"), Direct, "explicit-direct"),
    );
    for (kind, value, rule) in [
        ("host", "exact.example", "name"),
        ("host", "192.0.2.1", "literal"),
        ("ip", "2001:db8::2", "net"),
    ] {
        check(
            &view,
            kind,
            value,
            (
                Some(rule),
                "recover",
                Some("deny"),
                Reject,
                "explicit-reject",
            ),
        );
    }
}

#[test]
fn latency_excludes_missing_measurements_and_propagates_absent_candidates() {
    let text = format!(
        "{BASE}candidate absent route
candidate old route 89 down 0
candidate down route 91 down 0
candidate bare route 100 up
candidate z route 90 up 5
candidate b route 100 up 5
group empty latency absent old down bare
group tie latency old down bare z b
group fail first empty down
group missing first absent empty
group stale explicit old a old
group chosen explicit empty a empty
rule r1 host one tie
rule r2 host two fail
rule r3 host three missing
rule r4 host four stale
rule r5 host five chosen"
    );
    let imported = parse(&text);
    let view = imported.view().unwrap();
    check(
        &view,
        "host",
        "one",
        (Some("r1"), "tie", Some("z"), Route, "fresh-up"),
    );
    check(
        &view,
        "host",
        "three",
        (
            Some("r3"),
            "missing",
            Some("absent"),
            Unavailable,
            "missing",
        ),
    );
    check(
        &view,
        "host",
        "four",
        (Some("r4"), "stale", Some("old"), Unavailable, "stale"),
    );
    for (host, rule, group) in [("two", "r2", "fail"), ("five", "r5", "chosen")] {
        check(
            &view,
            "host",
            host,
            (Some(rule), group, None, Unavailable, "no-eligible-latency"),
        );
    }
    rejected(text.replace("default g", "default empty"), InvalidGraph);
}

// B05.4
#[test]
fn structural_errors_keep_stable_ties_and_never_expose_tokens_or_partial_warnings() {
    let text = "wayvex 2 0 0
candidate MARKER direct
group MARKER first later unknown
rule later host marker.example missing
group unused first MARKER
rule again host marker.example unused
candidate future route 1 up
default later";
    let error = rejected(text, InvalidReferences);
    assert_eq!(
        error.diagnostics().iter().map(details).collect::<Vec<_>>(),
        [
            (Error, "duplicate_id", 3, "id", Some(2)),
            (Error, "invalid_reference", 3, "member", Some(4)),
            (Error, "invalid_reference", 3, "member", None),
            (Error, "invalid_reference", 4, "group", None),
            (Error, "invalid_reference", 8, "group", Some(4)),
        ]
    );
    let renamed = text
        .replace("MARKER", "OTHER")
        .replace("marker.example", "other.example");
    let other = rejected(renamed, InvalidReferences);
    assert_eq!(error, other);
    let debug = format!("{error:?} {:?}", error.diagnostics());
    assert_eq!(debug, format!("{other:?} {:?}", other.diagnostics()));
    for token in ["MARKER", "marker.example", "unknown", "later", "wayvex"] {
        assert!(!debug.contains(token));
    }
    for body in ["candidate g reject", "group a first g", "rule a host x g"] {
        let error = rejected(format!("{BASE}{body}"), InvalidReferences);
        assert_eq!(error.diagnostics()[0].code(), "duplicate_id");
    }
    rejected(format!("{BASE}rule r host x a"), InvalidReferences);
    rejected(format!("{BASE}rule r host x missing\nbad"), InvalidSyntax);
}

#[test]
fn earliest_witness_and_reachability_use_all_structural_roots_and_edges() {
    let text = "wayvex 2 0 0
rule broad suffix example root
candidate leaf direct
group root explicit leaf leaf skipped
group unused first leaf

rule inner suffix sub.example shadowed
group skipped first leaf
rule exact host A.SUB.EXAMPLE root
group shadowed first leaf
group unused_tail first leaf
group fallback first leaf
default fallback";
    let imported = parse(text);
    let warnings = imported.warnings();
    assert_eq!(
        warnings.iter().map(details).collect::<Vec<_>>(),
        [
            (Warning, "unreachable_group", 5, "id", None),
            (Warning, "shadowed_rule", 7, "target", Some(2)),
            (Warning, "shadowed_rule", 9, "target", Some(2)),
            (Warning, "unreachable_group", 11, "id", None),
        ]
    );
    let redacted = format!("{warnings:?}");
    for token in ["broad", "unused", "example", "leaf", "EXAMPLE"] {
        assert!(!redacted.contains(token));
    }
    rejected(format!("{text}\ngroup cycle first cycle"), InvalidGraph);
    rejected(format!("{text}\ncandidate future route 1 up"), InvalidGraph);
}

#[test]
fn exact_coverage_requires_a_typed_singleton_or_normalized_equality() {
    for (earlier, later, shadowed) in [
        ("ip 192.0.2.1", "cidr 192.0.2.1/32", true),
        ("ip 192.0.2.1", "cidr 192.0.2.0/24", false),
        ("ip 2001:db8::1", "cidr 2001:db8::1/128", true),
        ("ip 2001:db8::1", "ip 2001:db8:0:0::1", true),
        ("host 192.0.2.1", "cidr 192.0.2.1/32", false),
        ("host TEST.example", "host test.EXAMPLE", true),
        ("host test.example", "suffix example", false),
        ("cidr 192.0.2.0/24", "ip 192.0.2.2", true),
        ("cidr 192.0.2.0/24", "cidr 192.0.2.128/25", true),
        ("cidr ::/0", "cidr 0.0.0.0/0", false),
    ] {
        let imported = parse(&format!("{BASE}rule r {earlier} g\nrule s {later} g"));
        assert_eq!(imported.warnings().len(), usize::from(shadowed));
    }
    for length in 251..=253 {
        let prefix = format!("{}.", "a".repeat(63)).repeat(3);
        let name = prefix + &"b".repeat(length - 192);
        let imported = parse(&format!(
            "{BASE}rule r host {name} g\nrule s suffix {name} g"
        ));
        assert_eq!(imported.warnings().len(), usize::from(length >= 252));
    }
    let union = parse(&format!(
        "{BASE}rule left cidr 192.0.2.0/25 g\nrule right cidr 192.0.2.128/25 g\n\
         rule whole cidr 192.0.2.0/24 g"
    ));
    assert!(union.warnings().is_empty());
}

#[test]
fn full_rule_budget_accepts_disjoint_and_equivalent_rules_without_truncation() {
    let mut distinct = BASE.to_owned();
    let mut equal = BASE.to_owned();
    for i in 0..512 {
        writeln!(distinct, "rule r{i} host h{i}.example g").unwrap();
        writeln!(equal, "rule r{i} host test.example g").unwrap();
    }
    let imported = parse(&distinct);
    assert!(imported.warnings().is_empty());
    check(
        &imported.view().unwrap(),
        "host",
        "h511.example",
        (Some("r511"), "g", Some("a"), Direct, "explicit-direct"),
    );
    rejected(format!("{distinct}rule extra host x g"), LimitExceeded);
    rejected(format!("{distinct}rule"), LimitExceeded);

    for i in 0..1023 {
        writeln!(equal, "group unused{i} first a").unwrap();
    }
    let imported = parse(&equal);
    let warnings = imported.warnings();
    assert_eq!(warnings.len(), 511 + 1023);
    for (index, warning) in warnings.iter().enumerate() {
        let line = index + 6;
        let expected = if index < 511 {
            (Warning, "shadowed_rule", line, "target", Some(5))
        } else {
            (Warning, "unreachable_group", line, "id", None)
        };
        assert_eq!(details(warning), expected);
    }
}

// B05.5
#[test]
fn retained_view_distinguishes_prefix_ids_near_the_end_of_input() {
    let padding = format!("{}\r\n", " ".repeat(16_382)).repeat(63);
    let mut bytes = format!(
        "wayvex 2 0 0\r\n{padding}\
         rule\tKey_10\thost test.example Key_1\r\n\
         group\tKey_1 explicit Key_100 Key Key_100\r\n\
         candidate Key direct\r\ncandidate\tKey_100\treject\r\n\
         group Key_11 first Key\r\ndefault\tKey_11"
    )
    .into_bytes();
    let mut store = Store::new(Imported::parse(&bytes).unwrap());
    bytes.fill(0);
    let previous = store.active();
    let old = previous.view().unwrap();
    store.replace(BASE.as_bytes()).unwrap();
    check(
        &old,
        "host",
        "test.example",
        (
            Some("Key_10"),
            "Key_1",
            Some("Key_100"),
            Reject,
            "explicit-reject",
        ),
    );
    check(
        &old,
        "host",
        "other.example",
        (None, "Key_11", Some("Key"), Direct, "explicit-direct"),
    );
}

fn check_fixture(view: &View<'_>) {
    check(
        view,
        "host",
        "test.example",
        (Some("broad"), "pool", Some("b"), Route, "fresh-up"),
    );
    check(
        view,
        "ip",
        "192.0.2.1",
        (None, "safe", Some("deny"), Reject, "explicit-reject"),
    );
}

#[test]
fn replacement_is_atomic_across_every_error_and_retained_views_survive_recovery() {
    let mut store = Store::new(parse(V1));
    let first: Arc<Imported> = store.active();
    let old = first.view().unwrap();
    let direct = (None, "home", Some("local"), Direct, "explicit-direct");
    check(&old, "host", "test.example", direct);

    let mut bytes = FIXTURE.as_bytes().to_vec();
    store.replace(&bytes).unwrap();
    bytes.fill(0);
    let second = store.active();
    assert!(!Arc::ptr_eq(&first, &second));
    assert_eq!(second.version(), Version::V2);
    let retained = second.view().unwrap();
    check_fixture(&retained);
    let expected = [(Warning, "shadowed_rule", 8, "target", Some(7))];
    let warnings = |data: &Imported| data.warnings().iter().map(details).collect::<Vec<_>>();
    assert_eq!(warnings(&second), expected);

    let failures = [
        (TooLarge, vec![0xff; MAX_BYTES + 1]),
        (InvalidUtf8, vec![0xff]),
        (InvalidHeader, b"wayvex".to_vec()),
        (
            UnsupportedVersion,
            FIXTURE.replace("wayvex 2", "wayvex 3").into_bytes(),
        ),
        (InvalidV1, b"wayvex 1 0 0".to_vec()),
        (
            LimitExceeded,
            format!("{BASE}{}", " ".repeat(16_385)).into_bytes(),
        ),
        (
            InvalidSyntax,
            format!("{FIXTURE}candidate MARKER").into_bytes(),
        ),
        (
            InvalidReferences,
            format!("{FIXTURE}group x first MARKER").into_bytes(),
        ),
        (
            InvalidGraph,
            format!("{FIXTURE}group x first x").into_bytes(),
        ),
    ];
    for _ in 0..2 {
        for (kind, input) in &failures {
            let error = store.replace(input).unwrap_err();
            assert_eq!(error, rejected(input, *kind));
            assert!(!format!("{error:?}").contains("MARKER"));
            let current = store.active();
            assert!(Arc::ptr_eq(&second, &current));
            assert_eq!(warnings(&current), expected);
            check_fixture(&current.view().unwrap());
            check_fixture(&retained);
            check(&old, "host", "test.example", direct);
        }
    }

    let recovery = V1.replace("local direct", "local reject");
    store.replace(recovery.as_bytes()).unwrap();
    let last = store.active();
    assert!(!Arc::ptr_eq(&second, &last));
    assert_eq!(last.version(), Version::V1);
    assert!(last.warnings().is_empty());
    check(
        &last.view().unwrap(),
        "host",
        "test.example",
        (None, "home", Some("local"), Reject, "explicit-reject"),
    );
    check_fixture(&retained);
    assert_eq!(warnings(&second), expected);
    check(&old, "host", "test.example", direct);
    assert_eq!(Arc::strong_count(&first), 1);
    assert_eq!(Arc::strong_count(&second), 1);
}
