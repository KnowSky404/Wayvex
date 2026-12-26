//! S1 independent acceptance. All times, role markers and decisions are synthetic.

use super::model::*;
use Action::*;
use Fault::*;
use Role::*;
use Verdict::*;
use wayvex::generation::{Generation, Generations};
use wayvex::import::Imported;
use wayvex::lease::{Error, Outcome::*, Phase::*, Stop::Explicit};

const CONFIG: &[u8] = b"wayvex 1 0 0\ncandidate c reject\ngroup g c\ndefault g";
const S: u64 = 1_000_000_000;
const START: Sample = at(0, 10);

const fn at(elapsed: u64, utc: u64) -> Sample {
    Sample {
        elapsed: Some(elapsed),
        utc: Some(utc),
        trust: Trust::Current,
    }
}

fn owner() -> Generations {
    Generations::new(Imported::parse(CONFIG).unwrap())
}

fn fresh() -> (Run, Generation) {
    let o = owner();
    let g = o.active();
    (Run::new(&o, &g, true, 7, 9).unwrap(), g)
}

fn active(run: &mut Run, g: &Generation, id: u64, service_end: u64, peer_end: u64) -> Session {
    let h = run.admit(id, START).unwrap();
    for (role, marker, end) in [(Service, 7, service_end), (Peer, 9, peer_end)] {
        let p = h.proof(g, role, marker, Pass, 10, end);
        run.apply(&h, Observe(&p), START).unwrap();
    }
    assert_eq!(run.phase(&h), Ok(Active));
    h
}

#[test]
fn only_active_allocation_creates_runs_and_activation_cannot_repin_them() {
    let mut o = owner();
    let g = o.active();
    let other = owner().active();
    let next = o.stage(&g, CONFIG).unwrap();
    for (expected, allowed, a, b) in [
        (&g, false, 7, 9),
        (&other, true, 7, 9),
        (&next, true, 7, 9),
        (&g, true, 0, 9),
        (&g, true, 7, 0),
        (&g, true, 7, 7),
    ] {
        assert!(matches!(Run::new(&o, expected, allowed, a, b), Err(Intent)));
    }
    let mut run = Run::new(&o, &g, true, 7, 9).unwrap();
    for (id, wrong) in [(1, &other), (2, &next)] {
        let h = run.admit(id, START).unwrap();
        let p = h.proof(wrong, Service, 7, Pass, 10, 11);
        assert_eq!(run.apply(&h, Observe(&p), START), Err(Rejected));
    }
    o.activate(&g, &next).unwrap();
    assert!(matches!(Run::new(&o, &g, true, 7, 9), Err(Intent)));
    let _old = active(&mut run, &g, 3, 11, 11);
    let mut new = Run::new(&o, &next, true, 7, 9).unwrap();
    let h = new.admit(1, START).unwrap();
    let stale = h.proof(&g, Service, 7, Pass, 10, 11);
    assert_eq!(new.apply(&h, Observe(&stale), START), Err(Rejected));
}

#[test]
fn all_verdict_pairs_in_both_orders_have_exactly_one_activating_path() {
    let mut activations = 0;
    for service in [Pass, Deny, Unknown] {
        for peer in [Pass, Deny, Unknown] {
            for reversed in [false, true] {
                let (mut run, g) = fresh();
                let h = run.admit(1, START).unwrap();
                let a = h.proof(&g, Service, 7, service, 10, 11);
                let b = h.proof(&g, Peer, 9, peer, 10, 11);
                let (first, second) = if reversed { (&b, &a) } else { (&a, &b) };
                let (one, two) = match (reversed, service, peer) {
                    (false, Pass, Pass) => (Ok(()), Ok(())),
                    (false, Pass, _) => (Ok(()), Err(Rejected)),
                    _ => (Err(Rejected), Err(Blocked)),
                };
                assert_eq!(run.apply(&h, Observe(first), START), one);
                assert_eq!(run.apply(&h, Output, START), Err(Blocked));
                assert_eq!(run.apply(&h, Observe(second), START), two);
                if two.is_ok() {
                    activations += 1;
                    assert_eq!(run.phase(&h), Ok(Active));
                    assert_eq!(run.apply(&h, Observe(second), START), Err(Rejected));
                }
                assert_eq!(run.phase(&h), Ok(Cleaning(Failed)));
                assert_eq!(run.snapshot().failed, 1);
                assert_eq!(run.outputs(), 0);
            }
        }
    }
    assert_eq!(activations, 1);
}

#[test]
fn marker_order_and_issue_floors_use_receipt_time_not_service_issue() {
    for (second, role, marker, issued, end) in [
        (false, Service, 9, 10, 20),
        (false, Service, 7, 9, 20),
        (false, Service, 7, 13, 20),
        (false, Service, 7, 10, 12),
        (true, Service, 7, 12, 20),
        (true, Peer, 7, 12, 20),
        (true, Peer, 9, 11, 20),
        (true, Peer, 9, 13, 20),
        (true, Peer, 9, 12, 12),
    ] {
        let (mut run, g) = fresh();
        let h = run.admit(1, START).unwrap();
        if second {
            let a = h.proof(&g, Service, 7, Pass, 10, 20);
            run.apply(&h, Observe(&a), at(0, 12)).unwrap();
        }
        let p = h.proof(&g, role, marker, Pass, issued, end);
        assert_eq!(run.apply(&h, Observe(&p), at(0, 12)), Err(Rejected));
        assert_eq!(run.phase(&h), Ok(Cleaning(Failed)));
    }
}

#[test]
fn foreign_handles_precede_time_but_foreign_proofs_follow_settlement() {
    let (mut run, g) = fresh();
    let a = run.admit(1, START).unwrap();
    let b = run.admit(2, START).unwrap();
    let alien = fresh().0.admit(1, START).unwrap();
    let before = run.snapshot();
    assert_eq!(run.apply(&alien, Cancel, at(u64::MAX, 0)), Err(Foreign));
    assert_eq!(run.dispose(&alien, true, u64::MAX), Err(Foreign));
    assert_eq!(run.snapshot(), before);
    for h in [&alien, &b] {
        let p = h.proof(&g, Service, 7, Pass, 10, 20);
        assert_eq!(run.apply(&a, Observe(&p), at(S, 11)), Err(Foreign));
        assert_eq!(run.snapshot().now, S);
    }
    for h in [&a, &b] {
        let p = h.proof(&g, Service, 7, Pass, 10, 12);
        run.apply(h, Observe(&p), at(S, 11)).unwrap();
    }
    let p = b.proof(&g, Peer, 9, Pass, 11, 20);
    assert_eq!(run.apply(&a, Observe(&p), at(5 * S, 12)), Err(Blocked));
    assert_eq!(run.phase(&a), Ok(Cleaning(SetupTimeout)));
    assert_eq!(run.snapshot().setup_timeouts, 2);
}

#[test]
fn earliest_utc_limit_expires_every_grant_before_stop_or_drain_work() {
    let (mut run, g) = fresh();
    let partial = run.admit(1, START).unwrap();
    let proof = partial.proof(&g, Service, 7, Pass, 10, 12);
    run.apply(&partial, Observe(&proof), START).unwrap();
    let a = active(&mut run, &g, 2, 12, 20);
    let b = active(&mut run, &g, 3, 20, 13);
    run.stop(Explicit, at(0, 12)).unwrap();
    assert_eq!(run.phase(&partial), Ok(Cleaning(Failed)));
    assert_eq!(run.phase(&a), Ok(Cleaning(Failed)));
    run.apply(&b, Output, at(0, 12)).unwrap();
    assert_eq!(run.apply(&b, Complete, at(0, 13)), Err(Blocked));
    assert_eq!(run.snapshot().failed, 3);
    assert_eq!(run.snapshot().held, 3);
    assert_eq!(run.outputs(), 1);
}

#[test]
fn output_refreshes_idle_only_for_its_session_and_completion_needs_own_progress() {
    let (mut run, g) = fresh();
    let a = active(&mut run, &g, 1, 20, 20);
    let b = active(&mut run, &g, 2, 20, 20);
    let c = run.admit(3, START).unwrap();
    assert_eq!(run.apply(&c, Complete, START), Err(Blocked));
    run.apply(&c, Cancel, START).unwrap();
    assert_eq!(
        run.dispose(&a, true, 0),
        Err(Lease(Error::InvalidTransition))
    );
    run.apply(&a, Output, at(29 * S, 10)).unwrap();
    assert_eq!(run.apply(&b, Complete, at(29 * S, 10)), Err(Blocked));
    run.advance(at(30 * S, 10)).unwrap();
    assert_eq!(run.phase(&b), Ok(Cleaning(IdleTimeout)));
    run.apply(&a, Complete, at(30 * S, 10)).unwrap();
    for action in [Output, Complete, Cancel] {
        assert_eq!(run.apply(&a, action, at(30 * S, 10)), Err(Blocked));
    }
    assert_eq!(run.phase(&a), Ok(Cleaning(Completed)));
    assert_eq!(run.outputs(), 1);
    assert_eq!(run.snapshot().held, 3);
}

#[test]
fn invalid_samples_abort_at_the_last_usable_elapsed_even_during_drain() {
    for trust in [
        Trust::Unknown,
        Trust::Stale,
        Trust::Revoked,
        Trust::Conflict,
        Trust::Withdrawn,
    ] {
        for drain in [false, true] {
            let (mut run, g) = fresh();
            let h = active(&mut run, &g, 1, 11, 11);
            if drain {
                run.stop(Explicit, START).unwrap();
            }
            let bad = Sample { trust, ..at(S, 11) };
            assert_eq!(run.apply(&h, Output, bad), Err(Untrusted));
            assert_eq!(run.phase(&h), Ok(Cleaning(Cancelled)));
            assert_eq!(run.outputs(), 0);
            run.dispose(&h, true, S).unwrap();
            assert_eq!(run.snapshot().exit, Some(17));
        }
    }
    for (bad, settled) in [
        (
            Sample {
                elapsed: None,
                ..START
            },
            S,
        ),
        (at(S - 1, 11), S),
        (
            Sample {
                utc: None,
                ..at(2 * S, 10)
            },
            2 * S,
        ),
        (at(2 * S, 9), 2 * S),
    ] {
        let (mut run, _) = fresh();
        let h = run.admit(1, at(S, 10)).unwrap();
        assert!(matches!(run.admit(2, bad), Err(Untrusted)));
        assert_eq!(run.snapshot().stopped_at, Some(settled));
        run.dispose(&h, true, settled).unwrap();
        assert_eq!(run.snapshot().exit, Some(17));
    }
}

#[test]
fn capacity_recovery_requires_disposal_and_cannot_revive_a_stale_handle() {
    let (mut run, g) = fresh();
    let h = active(&mut run, &g, 1, 20, 20);
    let stale = h.proof(&g, Service, 7, Pass, 10, 20);
    for id in 2..=32 {
        let _held = run.admit(id, START).unwrap();
    }
    assert!(matches!(run.admit(33, START), Err(Lease(Error::Full))));
    run.apply(&h, Cancel, START).unwrap();
    assert!(matches!(run.admit(34, START), Err(Lease(Error::Full))));
    run.dispose(&h, true, 0).unwrap();
    assert!(matches!(run.admit(34, START), Err(Lease(Error::InvalidId))));
    let next = run.admit(35, START).unwrap();
    assert_eq!(run.phase(&h), Err(Foreign));
    assert_eq!(run.dispose(&h, false, u64::MAX), Err(Foreign));
    assert_eq!(run.apply(&next, Observe(&stale), START), Err(Foreign));
    assert_eq!(run.phase(&next), Ok(Pending));
    let s = run.snapshot();
    assert_eq!((s.held, s.peak, s.refused, s.released), (32, 32, 2, 1));
}

#[test]
fn drain_accepts_valid_progress_only_before_grace_and_exit_freezes() {
    for (now, exit) in [(2 * S - 1, 0), (2 * S, 16)] {
        let (mut run, g) = fresh();
        let h = active(&mut run, &g, 1, 20, 20);
        run.stop(Explicit, START).unwrap();
        run.stop(Explicit, at(S, 10)).unwrap();
        let result = run.apply(&h, Output, at(now, 10));
        if now < 2 * S {
            result.unwrap();
            run.apply(&h, Complete, at(now, 10)).unwrap();
            assert_eq!(run.phase(&h), Ok(Cleaning(Completed)));
        } else {
            assert_eq!(result, Err(Blocked));
            assert_eq!(run.phase(&h), Ok(Cleaning(Cancelled)));
        }
        assert_eq!(run.snapshot().exit, None);
        run.dispose(&h, true, now).unwrap();
        assert_eq!(run.advance(at(now, 9)), Err(Untrusted));
        assert_eq!(run.snapshot().exit, Some(exit));
    }
}

#[test]
fn disposal_regression_aborts_without_release_and_grace_is_not_renewed() {
    let (mut run, g) = fresh();
    let h = active(&mut run, &g, 1, 100, 100);
    run.stop(Explicit, at(S, 10)).unwrap();
    assert!(matches!(run.admit(2, at(S, 10)), Err(Lease(Error::Closed))));
    run.stop(Explicit, at(2 * S, 10)).unwrap();
    assert_eq!(run.dispose(&h, true, S), Err(Untrusted));
    assert_eq!(run.snapshot().held, 1);
    run.dispose(&h, false, 3 * S).unwrap();
    let s = run.snapshot();
    assert_eq!(
        (s.stopped_at, s.cleanup_errors, s.exit),
        (Some(S), 2, Some(17))
    );
}

#[test]
fn elapsed_deadlines_win_over_new_utc_expiry_across_a_large_jump() {
    let (mut run, g) = fresh();
    let h = active(&mut run, &g, 1, 11, 11);
    run.advance(at(u64::MAX, u64::MAX)).unwrap();
    assert_eq!(run.phase(&h), Ok(Cleaning(IdleTimeout)));
    run.dispose(&h, true, u64::MAX).unwrap();
    assert_eq!(run.snapshot().exit, Some(16));
}
