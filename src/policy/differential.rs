use super::{Action, Decision, Policy, Visit};
use crate::config::{self, Sample, Target};
use std::collections::BTreeMap;

// The oracle uses a flat list of leaf encounters, independent of compilation,
// group traversal and the production freshness calculation.
fn check_decision(
    decision: Decision<'_>,
    rule: Option<&str>,
    group: &str,
    order: &[&str],
    reasons: &BTreeMap<&str, &str>,
    case: &str,
) {
    let mut expected = Vec::new();
    for &id in order {
        let reason = reasons[id];
        let selected = matches!(reason, "fresh-up" | "explicit-reject");
        expected.push((id, selected, reason));
        if selected {
            break;
        }
    }
    // With no winner, the first failed leaf supplies the summary.
    let &(id, _, reason) = expected
        .iter()
        .find(|entry| entry.1)
        .unwrap_or(&expected[0]);
    let action = match decision.action {
        Action::Route => "route",
        Action::Reject => "reject",
        Action::Unavailable => "unavailable",
        Action::Direct => panic!("reached the shadowed direct rule: {case}"),
    };
    let expected_action = match reason {
        "fresh-up" => "route",
        "explicit-reject" => "reject",
        _ => "unavailable",
    };
    assert_eq!(
        (
            decision.rule,
            decision.group,
            decision.candidate,
            action,
            decision.reason
        ),
        (rule, group, id, expected_action, reason),
        "{case}"
    );
    let actual: Vec<_> = decision
        .trace()
        .filter_map(|(_, id, visit)| match visit {
            Visit::Candidate { selected, reason } => Some((id, selected, reason)),
            Visit::Group => None,
        })
        .collect();
    assert_eq!(actual, expected, "{case}");
}

#[test]
fn shared_groups_match_flat_priorities_across_health_revisions() {
    // At time 100 with max age 10, stale overrides down.
    let states = [
        (None, "missing"),
        (Some((90, true)), "fresh-up"),
        (Some((100, false)), "down"),
        (Some((89, true)), "stale"),
        (Some((89, false)), "stale"),
    ];
    let hit = Target::Host("hit.example".into());
    let miss = Target::Host("miss.example".into());

    // Each layout has two paths to the same pair. Repeated failures must
    // appear at both positions if evaluation gets that far.
    for (branches, pair, order) in [
        ("left right", "a b", ["a", "b", "c", "d", "a", "b"]),
        ("left right", "b a", ["b", "a", "c", "d", "b", "a"]),
        ("right left", "a b", ["d", "a", "b", "a", "b", "c"]),
        ("right left", "b a", ["d", "b", "a", "b", "a", "c"]),
    ] {
        let input = format!(
            "wayvex 1 100 10
rule z_first host hit.example root
rule a_retry host hit.example bypass
default safe
group root {branches}
group left shared c
group right d shared
group shared {pair}
group safe d deny
group bypass local
candidate local direct
candidate deny reject
candidate d route
candidate c route
candidate b route
candidate a route"
        );
        let config = config::parse(&input).unwrap();
        let policy = Policy::compile(&config.graph).unwrap();
        let mut runtime = policy.runtime();

        // Four layouts x 5^4 complete revisions x two queries = 5,000 decisions.
        for index in 0..states.len().pow(4) {
            let mut digits = index;
            let mut health = config.health.clone();
            health.revision = index as u64 + 1;
            let mut reasons = BTreeMap::from([("deny", "explicit-reject")]);
            for id in ["a", "b", "c", "d"] {
                let (sample, reason) = states[digits % states.len()];
                digits /= states.len();
                reasons.insert(id, reason);
                if let Some((at, up)) = sample {
                    health.samples.insert(id.into(), Sample { at, up });
                }
            }
            let case = format!("{branches}, {pair}, revision {}", health.revision);
            let snapshot = runtime.capture(health, || config.now).expect(&case);
            check_decision(
                snapshot.explain(&hit),
                Some("z_first"),
                "root",
                &order,
                &reasons,
                &case,
            );
            check_decision(
                snapshot.explain(&miss),
                None,
                "safe",
                &["d", "deny"],
                &reasons,
                &case,
            );
        }
    }
}

#[test]
fn first_error_checks_roots_then_descends_unreachable_groups_in_member_order() {
    for (default, rule, child, expected) in [
        ("absent", "bad", "missing", "unknown group absent"),
        ("safe", "bad", "missing", "unknown group bad"),
        ("safe", "safe", "missing", "unknown member missing"),
        ("safe", "safe", "branch", "group cycle at branch"),
        ("safe", "safe", "safe", "unknown member sibling"),
    ] {
        let source = format!(
            "wayvex 1 0 0
candidate deny reject
group safe deny
group a branch sibling
group branch nested
group nested {child}
rule hit host hit.example {rule}
default {default}"
        );
        let config = config::parse(&source).unwrap();
        assert_eq!(Policy::compile(&config.graph).err().unwrap(), expected);
    }
}

#[test]
fn repeated_subgroup_compiles_once_but_traces_each_failed_visit() {
    let config = config::parse(
        "wayvex 1 0 0
group a shared shared stop
group shared offline
candidate offline route
candidate stop reject
default a",
    )
    .unwrap();
    let policy = Policy::compile(&config.graph).unwrap();
    assert_eq!(policy.order, ["shared", "a"]);
    let snapshot = policy.runtime().capture(config.health, || 0).unwrap();
    let decision = snapshot.explain(&Target::Host("miss.example".into()));
    assert_eq!(
        (decision.candidate, decision.action),
        ("stop", Action::Reject)
    );
    let visits: Vec<_> = decision.trace().map(|(depth, id, _)| (depth, id)).collect();
    assert_eq!(
        visits,
        [
            (0, "a"),
            (1, "shared"),
            (2, "offline"),
            (1, "shared"),
            (2, "offline"),
            (1, "stop")
        ]
    );
}
