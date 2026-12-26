//! S1 is confined to this integration test. No runtime code consumes its decisions.

#[path = "session/cases.rs"]
mod cases;
#[path = "session/model.rs"]
mod model;

use model::{Action, Role, Run, Sample, Trust, Verdict};
use wayvex::generation::Generations;
use wayvex::import::Imported;
use wayvex::lease::{Phase, Stop};

// Exhaust every four-event history for one lease against a small independent
// language of allowed prefixes. Timing, identity and capacity vary in cases.
#[test]
fn only_an_ordered_live_pair_allows_output() {
    let input = b"wayvex 1 0 0\ncandidate c reject\ngroup g c\ndefault g";
    let owner = Generations::new(Imported::parse(input).unwrap());
    let generation = owner.active();
    let time = Sample {
        elapsed: Some(0),
        utc: Some(1),
        trust: Trust::Current,
    };
    for mut sequence in 0..6_u32.pow(4) {
        let mut run = Run::new(&owner, &generation, true, 1, 2).unwrap();
        let session = run.admit(1, time).unwrap();
        let service = session.proof(&generation, Role::Service, 1, Verdict::Pass, 1, 2);
        let peer = session.proof(&generation, Role::Peer, 2, Verdict::Pass, 1, 2);
        let mut observed = Vec::new();
        let mut ended = false;
        let mut outputs = 0;
        for _ in 0..4 {
            let event = sequence % 6;
            sequence /= 6;
            let active = observed == [0, 1] && !ended;
            let action = match event {
                0 => Action::Observe(&service),
                1 => Action::Observe(&peer),
                2 => Action::Output,
                3 => Action::Complete,
                4 => Action::Cancel,
                _ => {
                    run.stop(Stop::Explicit, time).unwrap();
                    ended |= !active;
                    continue;
                }
            };
            let accepted = run.apply(&session, action, time).is_ok();
            if event == 2 {
                assert_eq!(accepted, active);
                outputs += u32::from(active);
            }
            match event {
                0 | 1 => {
                    observed.push(event);
                    ended |= ![0, 1].starts_with(&observed);
                }
                3 => ended |= active && outputs > 0,
                4 => ended = true,
                _ => {}
            }
            assert_eq!(run.outputs(), outputs);
            assert_eq!(matches!(run.phase(&session), Ok(Phase::Cleaning(_))), ended);
        }
    }
}

#[test]
fn a_timely_drain_can_finish_but_cannot_report_success_before_disposal() {
    const S: u64 = 1_000_000_000;
    let input = b"wayvex 2 0 0\ncandidate c reject\ngroup g first c\ndefault g";
    let owner = Generations::new(Imported::parse(input).unwrap());
    let generation = owner.active();
    let mut run = Run::new(&owner, &generation, true, 1, 2).unwrap();
    let at = |ns| Sample {
        elapsed: Some(ns),
        utc: Some(ns / S),
        trust: Trust::Current,
    };
    let session = run.admit(1, at(59 * S)).unwrap();
    for (role, marker) in [(Role::Service, 1), (Role::Peer, 2)] {
        let proof = session.proof(&generation, role, marker, Verdict::Pass, 59, 61);
        run.apply(&session, Action::Observe(&proof), at(59 * S))
            .unwrap();
    }
    run.stop(Stop::Explicit, at(59 * S)).unwrap();
    run.apply(&session, Action::Output, at(60 * S)).unwrap();
    run.apply(&session, Action::Complete, at(61 * S - 1))
        .unwrap();
    assert_eq!(run.snapshot().exit, None);
    run.dispose(&session, true, 61 * S - 1).unwrap();
    let final_state = run.snapshot();
    assert_eq!(
        (final_state.held, final_state.released, final_state.exit),
        (0, 1, Some(0))
    );
    assert_eq!(
        run.dispose(&session, false, u64::MAX),
        Err(model::Fault::Foreign)
    );
    assert_eq!(run.snapshot(), final_state);
}
