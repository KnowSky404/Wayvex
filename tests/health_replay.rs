//! Offline health replay through the public generation API.
use wayvex::Action::{Route, Unavailable};
use wayvex::generation::CompareError::*;
use wayvex::generation::ReplayError::{BackwardTime, Invalid};
use wayvex::generation::{Frame, Generation, Generations, Observation, Step, replay};
use wayvex::import::Imported;
use wayvex::{Action, Target};

const V1: &str = "wayvex 1 100 10
candidate a route 100 up
candidate local direct
group pool a
group safe local
rule hit host test.example pool
rule later host test.example safe
default safe
";

fn generation(source: &str) -> Generation {
    Generations::new(Imported::parse(source.as_bytes()).unwrap()).active()
}

fn target() -> Target {
    Target::parse("host", "test.example").unwrap()
}

fn sample(route: &str, up: bool, latency_ms: Option<u64>) -> Observation<'_> {
    Observation {
        route,
        at: 100,
        up,
        latency_ms,
    }
}

fn frame<'a>(now: u64, observations: &'a [Observation<'a>]) -> Frame<'a> {
    Frame { now, observations }
}

#[test]
fn equal_times_replace_all_samples_and_failures_never_retry_a_later_rule() {
    let up = [sample("a", true, None)];
    let down = [sample("a", false, None)];
    let frames = [
        frame(110, &up),
        frame(110, &[]),
        frame(110, &down),
        frame(111, &down),
    ];
    let steps = replay(&generation(V1), &target(), &frames).unwrap();
    let expected = [
        (Route, "fresh-up"),
        (Unavailable, "missing"),
        (Unavailable, "down"),
        (Unavailable, "stale"),
    ];
    assert_eq!(steps.len(), frames.len());
    for (i, step) in steps.iter().enumerate() {
        assert_eq!((step.index, step.now), (i, frames[i].now));
        let d = step.decision.as_ref().unwrap();
        assert_eq!(
            (d.rule(), d.group(), d.candidate()),
            (Some("hit"), "pool", Some("a"))
        );
        assert_eq!((d.action(), d.reason()), expected[i]);
    }
}

#[test]
fn alternating_replays_bind_the_current_target_and_reselect_the_winner() {
    let hit = target();
    let miss = Target::parse("host", "other.example").unwrap();
    for (version, strategy) in [(1, ""), (2, "first ")] {
        let g = generation(&format!(
            "wayvex {version} 100 10
candidate a route
candidate stop reject
candidate local direct
group pool {strategy}a stop
group safe {strategy}a local
rule hit host test.example pool
default safe"
        ));
        for (query, up, rule, group, winner) in [
            (&hit, true, Some("hit"), "pool", "a"),
            (&miss, false, None, "safe", "local"),
            (&hit, false, Some("hit"), "pool", "stop"),
            (&miss, true, None, "safe", "a"),
        ] {
            let steps = replay(&g, query, &[frame(100, &[sample("a", up, None)])]).unwrap();
            let d = steps[0].decision.as_ref().unwrap();
            assert_eq!(
                (d.rule(), d.group(), d.candidate()),
                (rule, group, Some(winner))
            );
        }
    }
}

#[test]
fn unusable_default_suppresses_even_a_healthy_match_then_recovers() {
    let source = V1.replace("local direct", "local route 100 up");
    let both = [sample("a", true, None), sample("local", true, None)];
    let frames = [frame(100, &both), frame(101, &both[..1]), frame(102, &both)];
    let steps = replay(&generation(&source), &target(), &frames).unwrap();
    assert_eq!(steps.len(), 3);
    assert_eq!(steps[0].decision.as_ref().unwrap().action(), Route);
    assert!(steps[1].decision.is_none());
    assert_eq!(steps[2].decision.as_ref().unwrap().action(), Route);
}

#[test]
fn v2_latency_default_outage_clears_the_previous_winner() {
    let source = "wayvex 2 100 10
candidate a route 100 up
candidate b route
candidate local route 100 up 1
group pool first a b
group safe latency local
rule hit host test.example pool
default safe";
    let initial = [sample("a", true, None), sample("local", true, Some(1))];
    let recovered = [sample("b", true, None), sample("local", true, Some(0))];
    let frames = [
        frame(100, &initial),
        frame(101, &initial[..1]),
        frame(102, &recovered),
    ];
    let steps = replay(&generation(source), &target(), &frames).unwrap();
    assert_eq!(steps[0].decision.as_ref().unwrap().candidate(), Some("a"));
    assert!(steps[1].decision.is_none());
    let current = steps[2].decision.as_ref().unwrap();
    assert_eq!((current.candidate(), current.action()), (Some("b"), Route));
}

#[test]
fn v2_explicit_never_switches_and_latency_recomputes_each_frame() {
    let source = "wayvex 2 100 10\ncandidate a route 100 up 1\ncandidate b route 100 up 2\n\
                  candidate deny reject\ngroup safe first deny\ngroup pool latency b a\n\
                  rule hit host test.example pool\ndefault safe";
    let tie = [sample("a", true, Some(1)), sample("b", true, Some(1))];
    let faster = [sample("a", true, Some(0)), sample("b", true, Some(1))];
    let none = [sample("a", false, Some(0)), sample("b", true, None)];
    let frames = [
        frame(100, &tie),
        frame(101, &faster),
        frame(102, &none),
        frame(103, &tie),
    ];
    let latency = replay(&generation(source), &target(), &frames).unwrap();
    let pinned = source.replace("latency b a", "explicit a b a");
    let explicit = replay(&generation(&pinned), &target(), &frames).unwrap();
    fn choices(steps: &[Step]) -> Vec<(Option<&str>, Action, &'static str)> {
        steps
            .iter()
            .map(|step| {
                let d = step.decision.as_ref().unwrap();
                (d.candidate(), d.action(), d.reason())
            })
            .collect()
    }
    let a = (Some("a"), Route, "fresh-up");
    let b = (Some("b"), Route, "fresh-up");
    let expected = [b, a, (None, Unavailable, "no-eligible-latency"), b];
    assert_eq!(choices(&latency), expected);
    assert_eq!(
        choices(&explicit),
        [a, a, (Some("a"), Unavailable, "down"), a]
    );

    // Pin the middle member. Neither terminal can replace the unavailable child.
    let nested = source.replace(
        "group pool latency b a",
        "candidate local direct\ngroup pool explicit child deny child local\ngroup child latency b a",
    );
    let steps = replay(&generation(&nested), &target(), &frames).unwrap();
    assert_eq!(choices(&steps), expected);
}

#[test]
fn invalid_second_frame_returns_only_the_indexed_error_and_leaves_the_generation_intact() {
    let g = generation(V1);
    let t = target();
    let up = || sample("a", true, None);
    for (now, bad, error) in [
        (98, vec![], BackwardTime(1)),
        (99, vec![up()], Invalid(Future(1))),
        (100, vec![up(), up()], Invalid(Duplicate(1))),
        (100, vec![sample("local", true, None)], Invalid(BadRoute(1))),
        (
            100,
            vec![sample("a", true, Some(0))],
            Invalid(UnsupportedLatency(1)),
        ),
    ] {
        assert_eq!(
            replay(&g, &t, &[frame(99, &[]), frame(now, &bad)]).err(),
            Some(error)
        );
    }
    assert_eq!(g.imported().view().unwrap().explain(&t).action(), Route);
}

#[test]
fn frame_count_and_single_source_work_budget_are_inclusive() {
    let t = target();
    let mut source = format!("{V1}{}", " ".repeat(262_144 - V1.len()));
    let g = generation(&source);
    assert!(replay(&g, &t, &[]).unwrap().is_empty());
    let frames: Vec<_> = (0..65).map(|now| frame(now, &[])).collect();
    assert_eq!(replay(&g, &t, &frames[..64]).unwrap().len(), 64);
    assert_eq!(
        replay(&generation(V1), &t, &frames).err(),
        Some(Invalid(Limit))
    );
    source.push(' ');
    assert_eq!(
        replay(&generation(&source), &t, &frames[..64]).err(),
        Some(Invalid(Limit))
    );
}

#[test]
fn observation_budgets_precede_sample_validation() {
    let g = generation(V1);
    let t = target();
    let many: Vec<_> = (0..4097).map(|_| sample("a", true, None)).collect();
    let long = "x".repeat(1_048_577);
    let oversized = [sample(&long, true, None)];
    for frames in [
        vec![frame(100, &many)],
        (0..5).map(|_| frame(100, &many[..4096])).collect(),
        vec![frame(100, &oversized)],
    ] {
        assert_eq!(replay(&g, &t, &frames).err(), Some(Invalid(Limit)));
    }
}

#[test]
fn ordered_pool_fails_over_stops_then_returns_to_the_recovered_primary() {
    let policy = "wayvex 1 10 5\ncandidate a route 10 up\ncandidate b route 10 up\n\
                  candidate deny reject\ngroup safe deny\ngroup pool a b\n\
                  rule hit host test.example pool\ndefault safe";
    let signal = |route, at, up| Observation {
        route,
        at,
        up,
        latency_ms: None,
    };
    let mut ids = String::from("ab");
    let (a, b) = ids.split_at(1);
    let initial = [signal(a, 10, true), signal(b, 12, true)];
    let down = [signal(a, 17, false)];
    let recovered = [signal(a, 18, true), signal(b, 18, true)];
    let frames = [
        frame(15, &initial),
        frame(16, &initial),
        frame(17, &down),
        frame(18, &recovered),
    ];
    let steps = replay(&generation(policy), &target(), &frames).unwrap();
    // Returned summaries must outlive both the generation and the caller's IDs.
    ids.make_ascii_uppercase();
    drop(ids);
    let choices: Vec<_> = steps
        .iter()
        .map(|step| {
            let d = step.decision.as_ref().unwrap();
            (d.candidate(), d.action(), d.reason())
        })
        .collect();
    assert_eq!(
        choices,
        [
            (Some("a"), Route, "fresh-up"),
            (Some("b"), Route, "fresh-up"),
            (Some("a"), Unavailable, "down"),
            (Some("a"), Route, "fresh-up")
        ]
    );
}

#[test]
fn v2_forward_references_recompute_shared_groups_for_each_frame() {
    let source = "wayvex 2 100 10
rule hit host test.example pool
group pool first left right
group right first shared b
group left first a shared
group shared first c
candidate b route
candidate c route
candidate a route
candidate deny reject
group safe first deny
default safe";
    let up = ["a", "c", "b"].map(|id| sample(id, true, None));
    let frames = [
        frame(100, &up),
        frame(101, &up[1..]),
        frame(102, &up[2..]),
        frame(103, &[]),
        frame(104, &up),
    ];
    let steps = replay(&generation(source), &target(), &frames).unwrap();
    let expected = [
        ("a", Route),
        ("c", Route),
        ("b", Route),
        ("a", Unavailable),
        ("a", Route),
    ];
    assert_eq!(steps.len(), expected.len());
    for (step, (candidate, action)) in steps.iter().zip(expected) {
        let d = step.decision.as_ref().unwrap();
        assert_eq!(
            (d.group(), d.candidate(), d.action()),
            ("pool", Some(candidate), action)
        );
    }
}
