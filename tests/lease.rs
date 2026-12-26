//! L1 acceptance through the public API with synthetic nanosecond timestamps.

use wayvex::lease::{
    Error::*, Event, Event::*, Lease, Outcome::*, Phase::*, Pool, Snapshot, Stop::*,
};

const S: u64 = 1_000_000_000;

#[test]
fn full_consumes_ids_and_only_disposal_frees_capacity() {
    let mut pool = Pool::new();
    assert!(matches!(pool.admit(0, 0), Err(InvalidId)));
    let first = pool.admit(2, 0).unwrap();
    for id in 3..=33 {
        // Discarding all these handles must leave their slots occupied.
        let _lease = pool.admit(id, 0).unwrap();
    }
    for id in [0, 32, 33] {
        assert!(matches!(pool.admit(id, 0), Err(InvalidId)));
    }
    assert!(matches!(pool.admit(40, 0), Err(Full)));
    pool.apply(&first, Cancel, 0).unwrap();
    assert!(matches!(pool.admit(41, 0), Err(Full)));
    pool.apply(&first, Release, 0).unwrap();
    assert!(matches!(pool.admit(41, 0), Err(InvalidId)));
    let last = pool.admit(u64::MAX, 0).unwrap();
    assert!(matches!(pool.admit(u64::MAX, 0), Err(InvalidId)));
    assert_eq!(pool.phase(&last), Ok(Pending));
    assert_eq!(pool.phase(&first), Err(UnknownLease));
    let state = pool.snapshot();
    assert_eq!((state.held, state.peak, state.highest), (32, 32, 8));
    assert_eq!((state.admitted, state.refused, state.released), (33, 2, 1));
}

#[test]
fn identity_precedes_clock_and_neither_error_advances_time() {
    let mut pool = Pool::default();
    assert_eq!(pool.snapshot(), Pool::new().snapshot());
    let stale = pool.admit(1, 5).unwrap();
    pool.apply(&stale, Fail, 5).unwrap();
    pool.apply(&stale, Release, 5).unwrap();
    let live = pool.admit(2, 5).unwrap();
    let foreign = Pool::new().admit(2, 5).unwrap();
    let before = pool.snapshot();
    for handle in [&stale, &foreign] {
        assert_eq!(pool.phase(handle), Err(UnknownLease));
        for now in [4, u64::MAX] {
            assert_eq!(pool.apply(handle, Activate, now), Err(UnknownLease));
        }
    }
    assert_eq!(pool.advance(4), Err(Clock));
    assert_eq!(pool.stop(OwnershipLost, 4), Err(Clock));
    assert_eq!(pool.apply(&live, Progress, 4), Err(Clock));
    assert!(matches!(pool.admit(3, 4), Err(Clock)));
    assert_eq!(pool.snapshot(), before);
    assert_eq!(pool.phase(&live), Ok(Pending));
    let _next = pool.admit(3, 5).unwrap();
}

fn disallowed(pool: &mut Pool, lease: &Lease, events: &[Event]) {
    let before = (pool.phase(lease), pool.snapshot());
    for &event in events {
        assert_eq!(pool.apply(lease, event, 0), Err(InvalidTransition));
        assert_eq!((pool.phase(lease), pool.snapshot()), before);
    }
}

#[test]
fn terminal_outcomes_are_single_and_immutable_in_both_working_phases() {
    let mut pool = Pool::new();
    for (id, terminal, outcome) in [
        (1, Cancel, Cancelled),
        (2, Fail, Failed),
        (3, Cancel, Cancelled),
        (4, Fail, Failed),
    ] {
        let lease = pool.admit(id, 0).unwrap();
        disallowed(
            &mut pool,
            &lease,
            &[Progress, Complete, Release, ReleaseWithError],
        );
        if id > 2 {
            pool.apply(&lease, Activate, 0).unwrap();
            disallowed(&mut pool, &lease, &[Activate, Release, ReleaseWithError]);
        }
        pool.apply(&lease, terminal, 0).unwrap();
        assert_eq!(pool.snapshot().highest, if id == 1 { 7 } else { 11 });
        disallowed(
            &mut pool,
            &lease,
            &[Activate, Progress, Complete, Cancel, Fail],
        );
        assert_eq!(pool.phase(&lease), Ok(Cleaning(outcome)));
        pool.apply(&lease, Release, 0).unwrap();
        assert_eq!(pool.apply(&lease, ReleaseWithError, 0), Err(UnknownLease));
    }
    pool.stop(Explicit, 0).unwrap();
    let state = pool.snapshot();
    assert_eq!(
        (state.failed, state.cancelled, state.released, state.exit),
        (2, 2, 4, Some(11))
    );
}

#[test]
fn bad_requests_still_settle_setup_and_refreshed_idle_at_equality() {
    let mut pool = Pool::new();
    let a = pool.admit(1, S).unwrap();
    pool.apply(&a, Activate, 6 * S - 1).unwrap();
    pool.apply(&a, Progress, 7 * S).unwrap();
    pool.advance(37 * S - 1).unwrap();
    assert_eq!(pool.phase(&a), Ok(Active));
    assert_eq!(pool.apply(&a, Complete, 37 * S), Err(InvalidTransition));
    assert_eq!(pool.phase(&a), Ok(Cleaning(IdleTimeout)));
    assert_eq!(pool.snapshot().highest, 9);
    let b = pool.admit(2, 37 * S).unwrap();
    assert!(matches!(pool.admit(2, 42 * S), Err(InvalidId)));
    assert_eq!(pool.phase(&b), Ok(Cleaning(SetupTimeout)));
    assert_eq!(pool.snapshot().highest, 10);
    pool.apply(&a, Release, 42 * S).unwrap();
    pool.apply(&b, Release, 42 * S).unwrap();
    pool.stop(Explicit, 42 * S).unwrap();
    assert_eq!(pool.snapshot().exit, Some(10));
}

#[test]
fn setup_wins_at_activation_and_failed_release_is_independent_of_grace() {
    let mut pool = Pool::new();
    let lease = pool.admit(1, 1).unwrap();
    assert_eq!(
        pool.apply(&lease, Activate, 5 * S + 1),
        Err(InvalidTransition)
    );
    assert_eq!(pool.phase(&lease), Ok(Cleaning(SetupTimeout)));
    pool.apply(&lease, ReleaseWithError, 5 * S + 1).unwrap();
    assert_eq!(pool.snapshot().exit, None);
    pool.stop(Explicit, 5 * S + 1).unwrap();
    let state = pool.snapshot();
    assert_eq!(
        (state.released, state.cleanup_errors, state.exit),
        (1, 1, Some(16))
    );
}

#[test]
fn explicit_drain_can_finish_across_auto_stop_and_freezes_at_last_release() {
    let mut pool = Pool::new();
    let a = pool.admit(1, 59 * S).unwrap();
    pool.apply(&a, Activate, 59 * S).unwrap();
    pool.stop(Explicit, 59 * S).unwrap();
    assert!(matches!(pool.admit(0, 59 * S), Err(Closed)));
    pool.apply(&a, Progress, 60 * S).unwrap();
    pool.apply(&a, Complete, 61 * S - 1).unwrap();
    assert_eq!(pool.phase(&a), Ok(Cleaning(Completed)));
    assert_eq!(pool.snapshot().exit, None);
    pool.apply(&a, Release, 61 * S - 1).unwrap();
    let frozen = pool.snapshot();
    assert_eq!((frozen.completed, frozen.exit), (1, Some(0)));
    pool.stop(OwnershipLost, 61 * S).unwrap();
    pool.advance(u64::MAX).unwrap();
    assert_eq!(
        pool.snapshot(),
        Snapshot {
            now: u64::MAX,
            ..frozen
        }
    );
}

#[test]
fn empty_stop_distinguishes_explicit_and_automatic_without_fake_cancellations() {
    for (now, expected) in [(60 * S - 1, 7), (60 * S, 15)] {
        let mut pool = Pool::new();
        pool.stop(Explicit, now).unwrap();
        assert!(matches!(pool.admit(1, now - 1), Err(Clock)));
        let state = pool.snapshot();
        assert_eq!(
            (state.cancelled, state.highest, state.exit),
            (0, expected, Some(expected))
        );
    }
}

#[test]
fn ownership_loss_interrupts_drain_and_outranks_later_cleanup_errors() {
    let mut pool = Pool::new();
    let active = pool.admit(1, 0).unwrap();
    let pending = pool.admit(2, 0).unwrap();
    pool.apply(&active, Activate, 0).unwrap();
    pool.stop(Explicit, S).unwrap();
    assert_eq!(pool.phase(&pending), Ok(Cleaning(Cancelled)));
    assert_eq!(pool.phase(&active), Ok(Active));
    pool.stop(OwnershipLost, 2 * S).unwrap();
    assert_eq!(pool.phase(&active), Ok(Cleaning(Cancelled)));
    assert_eq!(pool.snapshot().cleanup_errors, 0);
    pool.apply(&active, ReleaseWithError, 3 * S).unwrap();
    assert_eq!(pool.snapshot().cleanup_errors, 2);
    pool.apply(&pending, ReleaseWithError, u64::MAX).unwrap();
    let state = pool.snapshot();
    assert_eq!(
        (
            state.stopped_at,
            state.cancelled,
            state.cleanup_errors,
            state.exit
        ),
        (Some(S), 2, 3, Some(17))
    );
}

#[test]
fn jumping_to_max_preserves_deadline_order_and_one_grace_breach() {
    for steps in [&[][..], &[60 * S, 61 * S, 62 * S, 63 * S]] {
        let mut pool = Pool::new();
        let mut leases = Vec::new();
        for (id, start) in [(1, 30), (2, 31), (3, 32), (4, 33)] {
            let lease = pool.admit(id, start * S).unwrap();
            pool.apply(&lease, Activate, start * S).unwrap();
            leases.push(lease);
        }
        leases.push(pool.admit(5, 55 * S).unwrap());
        leases.push(pool.admit(6, 56 * S).unwrap());
        for &now in steps {
            pool.advance(now).unwrap();
        }
        assert!(matches!(pool.admit(7, u64::MAX), Err(Closed)));
        let expected = [
            IdleTimeout,
            IdleTimeout,
            IdleTimeout,
            Cancelled,
            SetupTimeout,
            Cancelled,
        ];
        for (lease, outcome) in leases.iter().zip(expected) {
            assert_eq!(pool.phase(lease), Ok(Cleaning(outcome)));
        }
        assert_eq!(
            pool.snapshot(),
            Snapshot {
                now: u64::MAX,
                stopped_at: Some(60 * S),
                held: 6,
                peak: 6,
                admitted: 6,
                refused: 0,
                released: 0,
                completed: 0,
                cancelled: 2,
                setup_timeouts: 1,
                idle_timeouts: 3,
                failed: 0,
                cleanup_errors: 1,
                highest: 16,
                exit: None,
            }
        );
        for lease in &leases {
            pool.apply(lease, Release, u64::MAX).unwrap();
        }
        assert_eq!(pool.snapshot().exit, Some(16));
    }
}
