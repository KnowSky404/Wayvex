use super::*;
use Kind::*;

const SECOND: u64 = 1_000_000_000;
const REFUSAL: usize = 96;
const STOP: usize = 102;

fn report() -> Report {
    let at_refusal = Totals {
        lookups: 1,
        reserved: 32,
        started: 32,
        attempts: 32,
        releases: 0,
        refused: 1,
        peak: 32,
        ..Totals::default()
    };
    Report {
        complete: true,
        at_refusal,
        final_counts: Totals {
            reserved: 33,
            started: 33,
            attempts: 33,
            releases: 33,
            ..at_refusal
        },
        live_tasks: 0,
        open_streams: 0,
        live_peers: 0,
        live_permits: 0,
        identity_leases: 0,
        exit: 11,
    }
}

// An interleaved record with tied timestamps. Never sort by time or ID.
fn trace(failed: u8) -> Vec<Event> {
    let pending = (1..=32).filter(|&id| id != failed).chain([34]);
    (1..=32)
        .map(Reserve)
        .chain((1..=32).rev().map(Start))
        .chain((1..=32).map(Attempt))
        .chain([
            RefusedAndClosed(33),
            Failed(failed),
            Released(failed),
            Reserve(34),
            Start(34),
            Attempt(34),
            Stop,
        ])
        .chain(pending.clone().map(Cancelled))
        .chain(pending.rev().map(Released))
        .chain([Quiescent])
        .map(|kind| Event { ns: 0, kind })
        .collect()
}

#[test]
fn interleaving_and_release_order_are_independent_of_attempt_numbers() {
    for failed in 1..=32 {
        let mut events = trace(failed);
        assert_eq!(events.len(), 168);
        assert!(check(&events, &report()).is_ok());
        events[STOP + 33..167].reverse();
        assert!(check(&events, &report()).is_ok());
    }
}

#[test]
fn missing_extra_and_misattributed_observations_fail_closed() {
    let mut events = trace(1);
    assert!(check(&events[..167], &report()).is_err());
    events.push(Event {
        ns: 0,
        kind: Quiescent,
    });
    assert!(check(&events, &report()).is_err());
    events.pop();

    for (index, kind) in [
        (0, Reserve(0)),
        (32, Start(255)),
        (64, Attempt(35)),
        (REFUSAL, Reserve(33)),
        (REFUSAL, RefusedAndClosed(34)),
        (REFUSAL + 1, Failed(33)),
        (STOP, Quiescent),
        (STOP + 1, Cancelled(1)),
        // Releasing the failed session twice balances the counts but leaks one permit.
        (STOP + 33, Released(1)),
        (167, Stop),
    ] {
        let mut changed = events.clone();
        changed[index].kind = kind;
        assert!(check(&changed, &report()).is_err());
    }
    // All counts and timestamps remain identical.
    for (a, b) in [
        (0, 63),
        (63, 64),
        (95, 96),
        (97, 98),
        (98, 99),
        (101, 102),
        (102, 103),
        (103, 166),
        (166, 167),
    ] {
        let mut changed = events.clone();
        changed.swap(a, b);
        assert!(check(&changed, &report()).is_err());
    }
}

fn from(events: &mut [Event], index: usize, ns: u64) {
    for event in &mut events[index..] {
        event.ns = ns;
    }
}

#[test]
fn deadlines_start_at_reservation_invocation_and_first_stop() {
    let mut events = trace(1);
    events[8].ns = 1;
    assert!(check(&events, &report()).is_err());

    // Only the failed worker reserved at zero. Starting it later cannot extend its budget.
    from(&mut events, 1, SECOND);
    from(&mut events, REFUSAL + 1, 5 * SECOND - 1);
    assert!(check(&events, &report()).is_ok());
    from(&mut events, REFUSAL + 1, 5 * SECOND);
    assert!(check(&events, &report()).is_err());

    // The oldest pending worker's deadline wins even if 34 was admitted just now.
    let mut events = trace(2);
    from(&mut events, 1, SECOND);
    from(&mut events, REFUSAL, 5 * SECOND - 1);
    assert!(check(&events, &report()).is_ok());
    from(&mut events, STOP, 5 * SECOND);
    assert!(check(&events, &report()).is_err());

    // Stop freezes cancellation. Cleanup crosses the run ceiling without a new grace period.
    let stop = 60 * SECOND - 1;
    from(&mut events, 0, 56 * SECOND);
    from(&mut events, STOP, stop);
    from(&mut events, STOP + 1, stop + 2 * SECOND - 1);
    assert!(check(&events, &report()).is_ok());
    for late in [stop + 2 * SECOND, u64::MAX] {
        events[167].ns = late;
        assert!(check(&events, &report()).is_err());
    }
    from(&mut events, STOP, 60 * SECOND);
    assert!(check(&events, &report()).is_err());
}

#[test]
fn independent_totals_at_both_checkpoints_are_required() {
    let events = trace(17);
    let corrupt: [fn(&mut Totals); 11] = [
        |t| t.lookups += 1,
        |t| t.reserved += 1,
        |t| t.started += 1,
        |t| t.attempts += 1,
        |t| t.releases += 1,
        |t| t.refused = 0,
        |t| t.peak += 1,
        |t| t.authenticated = 1,
        |t| t.queued_bytes = 1,
        |t| t.sent_bytes = 1,
        |t| t.unexpected = 1,
    ];
    for mutate in corrupt {
        let mut early = report();
        mutate(&mut early.at_refusal);
        assert!(check(&events, &early).is_err());
        let mut late = report();
        mutate(&mut late.final_counts);
        assert!(check(&events, &late).is_err());
    }
}

#[test]
fn incomplete_cleanup_or_wrong_terminal_priority_invalidates_the_report() {
    let events = trace(32);
    for bad in [
        Report {
            complete: false,
            ..report()
        },
        Report {
            live_tasks: 1,
            ..report()
        },
        Report {
            open_streams: 1,
            ..report()
        },
        Report {
            live_peers: 1,
            ..report()
        },
        Report {
            live_permits: 1,
            ..report()
        },
        Report {
            identity_leases: 1,
            ..report()
        },
    ] {
        assert!(check(&events, &bad).is_err());
    }
    for exit in [0, 7, 8, 16, 17] {
        assert!(check(&events, &Report { exit, ..report() }).is_err());
    }
}

#[test]
fn lease_pool_matches_independent_e1_checkpoints() {
    use wayvex::lease::{Event as Change, Outcome, Phase, Pool, Stop as Trigger};

    for failed in 1..=32 {
        let events = trace(failed);
        let expected = report();
        check(&events, &expected).unwrap();
        let mut pool = Pool::new();
        let mut leases = std::collections::BTreeMap::new();
        for observation in events {
            let now = observation.ns;
            match observation.kind {
                Reserve(id) => {
                    leases.insert(id, pool.admit(id.into(), now).unwrap());
                }
                Start(_) | Attempt(_) => {} // Outside the accounting model.
                RefusedAndClosed(id) => {
                    assert!(matches!(
                        pool.admit(id.into(), now),
                        Err(wayvex::lease::Error::Full)
                    ));
                    let actual = pool.snapshot();
                    assert_eq!(actual.admitted, expected.at_refusal.reserved);
                    assert_eq!(actual.refused, expected.at_refusal.refused);
                    assert_eq!(actual.released, expected.at_refusal.releases);
                    assert_eq!(u32::from(actual.peak), expected.at_refusal.peak);
                }
                Failed(id) => pool.apply(&leases[&id], Change::Fail, now).unwrap(),
                Stop => pool.stop(Trigger::Explicit, now).unwrap(),
                Cancelled(id) => assert_eq!(
                    pool.phase(&leases[&id]),
                    Ok(Phase::Cleaning(Outcome::Cancelled))
                ),
                Released(id) => pool.apply(&leases[&id], Change::Release, now).unwrap(),
                Quiescent => {
                    let actual = pool.snapshot();
                    assert_eq!(actual.admitted, expected.final_counts.reserved);
                    assert_eq!(actual.refused, expected.final_counts.refused);
                    assert_eq!(actual.released, expected.final_counts.releases);
                    assert_eq!(u32::from(actual.held), expected.live_permits);
                    assert_eq!(actual.exit, Some(expected.exit));
                }
            }
        }
    }
}
