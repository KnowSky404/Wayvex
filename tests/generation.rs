//! B06 acceptance through the public generation and import APIs.

use std::fmt::Write;
use wayvex::Action::{Reject, Route, Unavailable};
use wayvex::generation::CompareError::*;
use wayvex::generation::UpdateError::*;
use wayvex::generation::{
    CompareError, Generation, Generations, Observation, Scenario, Summary, UpdateError, compare,
};
use wayvex::import::{Imported, Version, View};
use wayvex::{Action, Target};

const V2: &str = "wayvex 2 100 10
candidate r route 100 up
candidate deny reject
group pool first r
group safe first deny
group spare first deny
rule hit host test.example pool
default safe
";

const V1: &str = "wayvex 1 100 10
candidate r route 100 up
candidate deny reject
group pool r
group safe deny
rule hit host test.example pool
default safe
";

fn owner(text: &str) -> Generations {
    Generations::new(Imported::parse(text.as_bytes()).unwrap())
}

fn pair(left: &str, right: &str) -> (Generation, Generation) {
    let mut store = owner(left);
    let active = store.active();
    let staged = store.stage(&active, right.as_bytes()).unwrap();
    (active, staged)
}

fn hit() -> Target {
    Target::parse("host", "test.example").unwrap()
}

fn original(view: &View<'_>) {
    let target = hit();
    let outcome = view.explain(&target);
    assert_eq!(outcome.rule(), Some("hit"));
    assert_eq!(outcome.group(), "pool");
    assert_eq!(outcome.candidate(), Some("r"));
    assert_eq!(outcome.action(), Route);
    assert_eq!(outcome.reason(), "fresh-up");
}

fn same(actual: &Generation, expected: &Generation, number: u64) {
    assert!(actual.same(expected));
    assert!(std::ptr::eq(actual.imported(), expected.imported()));
    assert_eq!(actual.number(), number);
}

fn failed_update(
    store: &mut Generations,
    expected: UpdateError,
    attempt: impl FnOnce(&mut Generations) -> Result<(), UpdateError>,
) {
    let active = store.active();
    let number = active.number();
    let staged = store.staged().map(|g| (g.number(), g));
    let error = attempt(store).unwrap_err();
    assert_eq!(error, expected);
    assert!(!format!("{error:?}").contains("MARKER"));
    same(&store.active(), &active, number);
    match staged {
        Some((n, before)) => same(&store.staged().unwrap(), &before, n),
        None => assert!(store.staged().is_none()),
    }
    for generation in [store.active()].into_iter().chain(store.staged()) {
        original(&generation.imported().view().unwrap());
        let warnings = generation.imported().warnings();
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].code(), "unreachable_group");
        assert_eq!(warnings[0].line(), 6);
    }
}

// B06.1 and B06.2
#[test]
fn equal_number_foreign_handles_cannot_change_either_slot() {
    let mut store = owner(V2);
    let active = store.active();
    assert_eq!(active.number(), 1);
    assert!(store.staged().is_none());
    let (foreign, foreign_stage) = pair(V2, V2);
    assert_eq!(foreign.number(), active.number());
    assert!(!foreign.same(&active));
    failed_update(&mut store, StaleActive, |s| s.activate(&foreign, &active));
    failed_update(&mut store, Empty, |s| s.activate(&active, &foreign_stage));
    failed_update(&mut store, Empty, |s| s.discard(&active, &active));

    let invalid = b"wayvex 2 0 0\ngroup g first MARKER\ndefault g";
    let error = Imported::parse(invalid).err().unwrap();
    assert!(!error.diagnostics().is_empty());
    failed_update(&mut store, Invalid(error), |s| {
        s.stage(&active, invalid).map(drop)
    });

    let reader = active.clone();
    same(&reader, &active, 1);
    let staged = store.stage(&reader, V2.as_bytes()).unwrap();
    same(&store.active(), &active, 1);
    same(&store.staged().unwrap(), &staged, 2);
    assert_eq!(staged.number(), foreign_stage.number());
    assert!(!staged.same(&foreign_stage));
    assert!(!staged.same(&active));
    failed_update(&mut store, StaleActive, |s| {
        s.stage(&foreign, invalid).map(drop)
    });
    failed_update(&mut store, Occupied, |s| {
        s.stage(&active, invalid).map(drop)
    });
    failed_update(&mut store, StaleActive, |s| {
        s.discard(&foreign, &foreign_stage)
    });
    failed_update(&mut store, StaleStage, |s| {
        s.activate(&active, &foreign_stage)
    });
    failed_update(&mut store, StaleStage, |s| {
        s.discard(&active, &foreign_stage)
    });
    store.activate(&active, &staged).unwrap();
    same(&store.active(), &staged, 2);
    assert!(store.staged().is_none());
    assert_eq!(store.stage(&staged, V1.as_bytes()).unwrap().number(), 3);
}

#[test]
fn discard_and_identical_restage_never_reuse_authority_or_numbers() {
    let mut store = owner(V2);
    let active = store.active();
    let first = store.stage(&active, V2.as_bytes()).unwrap();
    let reader = first.imported().view().unwrap();
    store.discard(&active, &first).unwrap();
    same(&store.active(), &active, 1);
    assert!(store.staged().is_none());
    failed_update(&mut store, Empty, |s| s.discard(&active, &first));

    let second = store.stage(&active, V2.as_bytes()).unwrap();
    assert!(!first.same(&second));
    same(&store.staged().unwrap(), &second, 3);
    failed_update(&mut store, StaleStage, |s| s.activate(&active, &first));
    failed_update(&mut store, StaleStage, |s| s.discard(&active, &first));
    store.activate(&active, &second).unwrap();
    same(&store.active(), &second, 3);
    failed_update(&mut store, StaleActive, |s| s.activate(&active, &second));
    failed_update(&mut store, Empty, |s| s.activate(&second, &second));
    failed_update(&mut store, StaleActive, |s| s.stage(&active, b"").map(drop));

    let next = store.stage(&second, V2.as_bytes()).unwrap();
    same(&store.staged().unwrap(), &next, 4);
    failed_update(&mut store, StaleActive, |s| s.discard(&active, &next));
    failed_update(&mut store, StaleActive, |s| s.activate(&active, &next));
    drop(store);
    original(&reader);
    let target = hit();
    let observations = [observation("r", 10, true, None)];
    let cases = [case(&target, 10, &observations)];
    for handle in [&active, &first, &second, &next] {
        original(&handle.imported().view().unwrap());
        assert!(compare(&first, handle, &cases).unwrap().is_empty());
    }
}

fn observation(route: &str, at: u64, up: bool, latency_ms: Option<u64>) -> Observation<'_> {
    Observation {
        route,
        at,
        up,
        latency_ms,
    }
}

fn case<'a>(target: &'a Target, now: u64, observations: &'a [Observation<'a>]) -> Scenario<'a> {
    Scenario {
        target,
        now,
        observations,
    }
}

fn summary(value: &Summary) -> (Option<&str>, &str, Option<&str>, Action, &'static str) {
    (
        value.rule(),
        value.group(),
        value.candidate(),
        value.action(),
        value.reason(),
    )
}

fn fails(left: &Generation, right: &Generation, cases: &[Scenario<'_>], expected: CompareError) {
    let error = compare(left, right, cases).err().unwrap();
    assert_eq!(error, expected);
    assert!(!format!("{error:?}").contains("MARKER"));
}

// B06.3
#[test]
fn age_boundary_repeated_cases_and_omissions_preserve_the_original_views() {
    let mut store = owner(V2);
    let left = store.active();
    let shorter = V2.replace("100 10\n", "100 9\n");
    let right = store.stage(&left, shorter.as_bytes()).unwrap();
    let old_view = left.imported().view().unwrap();
    let staged_view = right.imported().view().unwrap();
    let target = hit();
    let sample = [observation("r", 90, true, None)];
    let cases = [
        case(&target, 100, &sample),
        case(&target, 100, &[]),
        case(&target, 100, &sample),
    ];
    let changes = compare(&left, &right, &cases).unwrap();
    assert_eq!(changes.len(), 2);
    for (change, index) in changes.iter().zip([0, 2]) {
        assert_eq!(change.index(), index);
        assert_eq!(
            summary(change.before()),
            (Some("hit"), "pool", Some("r"), Route, "fresh-up")
        );
        assert_eq!(
            summary(change.after()),
            (Some("hit"), "pool", Some("r"), Unavailable, "stale")
        );
    }
    assert!(compare(&left, &left, &cases).unwrap().is_empty());
    same(&store.active(), &left, 1);
    same(&store.staged().unwrap(), &right, 2);
    let invalid = [observation("MARKER", 0, true, None)];
    fails(&left, &right, &[case(&target, 0, &invalid)], BadRoute(0));
    fails(&left, &left, &[case(&target, 0, &invalid)], BadRoute(0));
    same(&store.active(), &left, 1);
    same(&store.staged().unwrap(), &right, 2);
    store.activate(&left, &right).unwrap();
    same(&store.active(), &right, 2);
    assert!(store.staged().is_none());
    original(&old_view);
    original(&staged_view);
    for handle in [&left, &right] {
        original(&handle.imported().view().unwrap());
        assert_eq!(handle.imported().warnings()[0].code(), "unreachable_group");
    }
    let reverse = compare(&right, &left, &cases).unwrap();
    assert_eq!(reverse.len(), 2);
    assert_eq!(summary(reverse[0].before()), summary(changes[0].after()));
}

#[test]
fn a_hit_cannot_fall_through_and_each_case_uses_its_own_target() {
    let fallback = format!("{V2}rule later host test.example safe\n");
    let with_member = fallback.replace("pool first r", "pool first r deny");
    let (left, right) = pair(&fallback, &with_member);
    let target = hit();
    let other = Target::parse("host", "other.example").unwrap();
    let cases = [case(&other, 100, &[]), case(&target, 100, &[])];
    let changes = compare(&left, &right, &cases).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].index(), 1);
    assert_eq!(
        summary(changes[0].before()),
        (Some("hit"), "pool", Some("r"), Unavailable, "missing")
    );
    assert_eq!(
        summary(changes[0].after()),
        (Some("hit"), "pool", Some("deny"), Reject, "explicit-reject")
    );
}

#[test]
fn v1_comparison_shares_observations_but_not_age_limits_or_prior_cases() {
    // Distinct rule IDs keep both summaries visible even when the outcomes agree.
    let shorter = V1
        .replace("100 10\n", "100 5\n")
        .replace("rule hit", "rule new");
    let (left, right) = pair(V1, &shorter);
    let target = hit();
    let up = [observation("r", 90, true, None)];
    let down = [observation("r", 90, false, None)];
    let cases = [
        case(&target, 100, &up),
        case(&target, 95, &down),
        case(&target, 95, &[]),
        case(&target, 95, &up),
    ];
    let changes = compare(&left, &right, &cases).unwrap();
    assert_eq!(changes.len(), cases.len());
    let expected = [
        ("fresh-up", "stale"),
        ("down", "down"),
        ("missing", "missing"),
        ("fresh-up", "fresh-up"),
    ];
    for (change, reasons) in changes.iter().zip(expected) {
        assert_eq!((change.before().reason(), change.after().reason()), reasons);
    }
}

#[test]
fn mixed_versions_use_independent_decreasing_times_and_compare_reason_alone() {
    let target = hit();
    let down = [observation("r", 0, false, None)];
    let up = [observation("r", 0, true, None)];
    let cases = [
        case(&target, 10, &down),
        case(&target, 0, &up),
        case(&target, 0, &[]),
    ];
    let (left, equal) = pair(V1, V2);
    assert_eq!(left.imported().version(), Version::V1);
    assert_eq!(equal.imported().version(), Version::V2);
    assert!(compare(&left, &equal, &cases).unwrap().is_empty());
    let (left, right) = pair(V1, &V2.replace("100 10\n", "100 9\n"));
    let changes = compare(&left, &right, &cases).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].index(), 0);
    assert_eq!(
        summary(changes[0].before()),
        (Some("hit"), "pool", Some("r"), Unavailable, "down")
    );
    assert_eq!(
        summary(changes[0].after()),
        (Some("hit"), "pool", Some("r"), Unavailable, "stale")
    );
}

#[test]
fn omitted_disjoint_routes_are_missing_and_each_id_alone_can_change() {
    let target = hit();
    let cases = [case(&target, 100, &[])];
    let renamed = V2
        .replace("candidate r route", "candidate other route")
        .replace("first r\n", "first other\n");
    for (right, expected) in [
        (
            V2.replace("rule hit", "rule other"),
            (Some("other"), "pool", Some("r")),
        ),
        (
            V2.replace("pool", "other"),
            (Some("hit"), "other", Some("r")),
        ),
        (renamed.clone(), (Some("hit"), "pool", Some("other"))),
    ] {
        let (a, b) = pair(V2, &right);
        let changes = compare(&a, &b, &cases).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(
            summary(changes[0].before()),
            (Some("hit"), "pool", Some("r"), Unavailable, "missing")
        );
        let (rule, group, candidate) = expected;
        assert_eq!(
            summary(changes[0].after()),
            (rule, group, candidate, Unavailable, "missing")
        );
    }
    let (left, right) = pair(V2, &renamed);
    for route in ["r", "other", "pool", "deny"] {
        let observations = [observation(route, 0, true, None)];
        fails(
            &left,
            &right,
            &[case(&target, 0, &observations)],
            BadRoute(0),
        );
    }
}

#[test]
fn latency_uses_only_case_measurements_and_changes_outlive_all_inputs() {
    let changes = {
        let latency = V2.replace(
            "group pool first r",
            "candidate b route 100 up 0\ngroup pool latency b r",
        );
        let explicit = latency.replace("latency b r", "explicit r b r");
        let (left, right) = pair(&latency, &explicit);
        let target = hit();
        let tie = [
            observation("r", 100, true, Some(u64::MAX)),
            observation("b", 100, true, Some(u64::MAX)),
        ];
        let zero = [
            observation("b", 100, true, Some(1)),
            observation("r", 100, true, Some(0)),
        ];
        let unmeasured = [
            observation("r", 100, true, None),
            observation("b", 100, false, Some(0)),
        ];
        let cases = [
            case(&target, 100, &tie),
            case(&target, 100, &zero),
            case(&target, 100, &unmeasured),
        ];
        compare(&left, &right, &cases).unwrap()
    };
    assert_eq!(changes.len(), 2);
    assert_eq!(changes[0].index(), 0);
    assert_eq!(changes[0].before().candidate(), Some("b"));
    assert_eq!(changes[0].after().candidate(), Some("r"));
    assert_eq!(changes[1].index(), 2);
    assert_eq!(
        summary(changes[1].before()),
        (
            Some("hit"),
            "pool",
            None,
            Unavailable,
            "no-eligible-latency"
        )
    );
    assert_eq!(
        summary(changes[1].after()),
        (Some("hit"), "pool", Some("r"), Route, "fresh-up")
    );
}

#[test]
fn unequal_latency_pools_keep_each_side_and_case_independent() {
    let small = V2.replace(
        "group pool first r",
        "candidate b route\ngroup pool latency r",
    );
    let large = small.replace(
        "group pool latency r",
        "candidate c route 100 up 0\ngroup extra first c\ngroup pool latency c b r",
    );
    let (left, right) = pair(&small, &large);
    let target = hit();
    let both = [
        observation("r", 100, true, Some(2)),
        observation("b", 100, true, Some(1)),
    ];
    let cases = [
        case(&target, 100, &both),
        case(&target, 100, &[]),
        case(&target, 100, &both[1..]),
        case(&target, 100, &both[..1]),
        case(&target, 100, &both),
    ];
    let r = (Some("hit"), "pool", Some("r"), Route, "fresh-up");
    let b = (Some("hit"), "pool", Some("b"), Route, "fresh-up");
    let none = (
        Some("hit"),
        "pool",
        None,
        Unavailable,
        "no-eligible-latency",
    );
    for (from, to, expected) in [
        (&left, &right, [(0, r, b), (2, none, b), (4, r, b)]),
        (&right, &left, [(0, b, r), (2, b, none), (4, b, r)]),
    ] {
        let changes = compare(from, to, &cases).unwrap();
        let actual: Vec<_> = changes
            .iter()
            .map(|c| (c.index(), summary(c.before()), summary(c.after())))
            .collect();
        assert_eq!(actual, expected);
    }
}

#[test]
fn both_defaults_must_be_usable_on_hits_and_observation_errors_win() {
    let target = hit();
    let measured = [observation("r", 100, true, Some(0))];
    let plain = [observation("r", 100, true, None)];
    let latency = V2
        .replace("100 up", "100 up 1")
        .replace("safe first deny", "safe latency r");
    let (a, b) = pair(V1, &latency);
    for (left, right) in [(&a, &b), (&b, &a)] {
        fails(
            left,
            right,
            &[case(&target, 100, &plain)],
            UnusableDefault(0),
        );
        fails(
            left,
            right,
            &[case(&target, 100, &measured)],
            UnsupportedLatency(0),
        );
    }
    let (a, b) = pair(&V1.replace("default safe", "default pool"), V2);
    for (left, right) in [(&a, &b), (&b, &a)] {
        let cases = [case(&target, 100, &plain), case(&target, 100, &[])];
        fails(left, right, &cases, UnusableDefault(1));
        let bad = [observation("MARKER", 100, true, None)];
        let cases = [case(&target, 100, &[]), case(&target, 100, &bad)];
        fails(left, right, &cases, UnusableDefault(0));
    }
}

// B06.4
#[test]
fn invalid_last_case_returns_only_the_first_error_in_observation_order() {
    let (left, right) = pair(V1, &V2.replace("rule hit", "rule changed"));
    let target = hit();
    let valid = [observation("r", 100, true, None)];
    let first = case(&target, 100, &valid);
    assert_eq!(compare(&left, &right, &[first]).unwrap().len(), 1);

    for (bad, expected) in [
        (
            vec![
                observation("r", 0, true, None),
                observation("r", 1, true, Some(0)),
            ],
            Duplicate(1),
        ),
        (vec![observation("MARKER", 1, true, Some(0))], BadRoute(1)),
        (vec![observation("r", 1, true, Some(0))], Future(1)),
        (
            vec![
                observation("r", 0, true, Some(0)),
                observation("MARKER", 1, true, None),
            ],
            UnsupportedLatency(1),
        ),
    ] {
        let cases = [case(&target, 100, &valid), case(&target, 0, &bad)];
        fails(&left, &right, &cases, expected);
    }
    let bad = [observation("r", 1, true, None)];
    let later = [observation("MARKER", 0, true, None)];
    let cases = [case(&target, 0, &bad), case(&target, 0, &later)];
    fails(&left, &right, &cases, Future(0));
}

#[test]
fn lineage_precedes_limits_and_limits_precede_case_validation() {
    let target = Target::parse("ip", "192.0.2.1").unwrap();
    let (left, right) = pair(V1, &V2.replace("safe", "fallback"));
    let foreign = owner(V1).active();
    assert!(compare(&left, &right, &[]).unwrap().is_empty());
    fails(&left, &foreign, &[], Foreign);
    let bad = [observation("MARKER", 0, true, None)];
    let mut cases: Vec<_> = (0..64).map(|_| case(&target, 0, &[])).collect();
    let changes = compare(&left, &right, &cases).unwrap();
    assert_eq!(changes.len(), 64);
    for (index, change) in changes.iter().enumerate() {
        assert_eq!(change.index(), index);
        assert_eq!(
            summary(change.before()),
            (None, "safe", Some("deny"), Reject, "explicit-reject")
        );
        assert_eq!(change.after().group(), "fallback");
    }
    cases.push(case(&target, 0, &[]));
    fails(&left, &right, &cases, Limit);
    cases[0] = case(&target, 0, &bad);
    fails(&left, &right, &cases, Limit);
    fails(&left, &foreign, &cases, Foreign);
}

#[test]
fn observation_count_limits_are_independent_of_route_byte_limits() {
    let mut text = V1.to_owned();
    let ids: Vec<_> = (0..4097).map(|n| format!("c{n}")).collect();
    for id in &ids {
        writeln!(text, "candidate {id} route").unwrap();
    }
    let (left, right) = pair(&text, &text);
    let target = hit();
    let all: Vec<_> = ids
        .iter()
        .map(|id| observation(id, 0, true, None))
        .collect();
    let mut cases: Vec<_> = (0..4).map(|_| case(&target, 0, &all[..4096])).collect();
    assert!(compare(&left, &right, &cases).unwrap().is_empty());
    cases.push(case(&target, 0, &all[..1]));
    fails(&left, &right, &cases, Limit);
    fails(&left, &right, &[case(&target, 0, &all)], Limit);
}

#[test]
fn aggregate_route_bytes_count_repetitions_across_cases() {
    // V1 allows a 65-byte ID. Swap one route to exceed only the byte budget.
    let mut text = V1.to_owned();
    let ids: Vec<_> = (0..4096).map(|n| format!("r{n:063}")).collect();
    let longer = "x".repeat(65);
    for id in ids.iter().chain([&longer]) {
        writeln!(text, "candidate {id} route").unwrap();
    }
    let (left, right) = pair(&text, &text);
    let target = hit();
    let all: Vec<_> = ids
        .iter()
        .map(|id| observation(id, 0, true, None))
        .collect();
    assert_eq!(4 * ids.iter().map(String::len).sum::<usize>(), 1_048_576);
    let mut extra: Vec<_> = ids[1..]
        .iter()
        .map(|id| observation(id, 0, true, None))
        .collect();
    extra.push(observation(&longer, 0, true, None));
    let mut cases: Vec<_> = (0..4).map(|_| case(&target, 0, &all)).collect();
    assert!(compare(&left, &right, &cases).unwrap().is_empty());
    cases[3] = case(&target, 0, &extra);
    fails(&left, &right, &cases, Limit);
}

#[test]
fn source_product_uses_both_original_lengths_including_ignored_bytes() {
    let target = hit();
    let cases: Vec<_> = (0..64).map(|_| case(&target, 0, &[])).collect();
    let left = format!("{V1}{}", " ".repeat(65_536 - V1.len()));
    let mut right = format!("{V2}{}", "\n".repeat(196_608 - V2.len()));
    assert_eq!(cases.len() * (left.len() + right.len()), 16_777_216);
    let (a, b) = pair(&left, &right);
    assert!(compare(&a, &b, &cases).unwrap().is_empty());
    assert!(compare(&b, &a, &cases).unwrap().is_empty());
    right.push('\n');
    let (a, b) = pair(&left, &right);
    fails(&a, &b, &cases, Limit);
    fails(&b, &a, &cases, Limit);
    assert!(compare(&a, &b, &cases[..63]).unwrap().is_empty());
}
