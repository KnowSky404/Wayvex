//! Bounded, caller-driven accounting for offline work. Times are nanoseconds
//! since invocation. Callers own the resources and report their disposal.
//! The pool never reads a clock, starts work or performs cleanup.
//!
//! ```
//! use wayvex::lease::{Event, Pool, Stop};
//! let mut pool = Pool::new();
//! let lease = pool.admit(1, 0)?;
//! pool.apply(&lease, Event::Activate, 1)?;
//! pool.stop(Stop::Explicit, 2)?;
//! pool.apply(&lease, Event::Complete, 3)?;
//! assert_eq!(pool.snapshot().exit, None); // Still held for cleanup.
//! pool.apply(&lease, Event::Release, 4)?;
//! assert_eq!(pool.snapshot().exit, Some(0));
//! # Ok::<(), wayvex::lease::Error>(())
//! ```

use std::sync::Arc;

const CAPACITY: usize = 32;
const SECOND: u64 = 1_000_000_000;
const RUN: u64 = 60 * SECOND;
const GRACE: u64 = 2 * SECOND;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Clock,
    InvalidId,
    UnknownLease,
    InvalidTransition,
    Closed,
    Full,
}

/// Progress asserts positive work. Complete asserts verified completion.
/// Both releases attest disposal, even when cleanup reported an error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    Activate,
    Progress,
    Complete,
    Fail,
    Cancel,
    Release,
    ReleaseWithError,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stop {
    Explicit,
    OwnershipLost,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Pending,
    Active,
    Cleaning(Outcome),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Completed,
    Cancelled,
    SetupTimeout,
    IdleTimeout,
    Failed,
}

/// Detached counters. Totals saturate independently of live occupancy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Snapshot {
    pub now: u64,
    pub stopped_at: Option<u64>,
    pub held: u8,
    pub peak: u8,
    pub admitted: u32,
    pub refused: u32,
    pub released: u32,
    pub completed: u32,
    pub cancelled: u32,
    pub setup_timeouts: u32,
    pub idle_timeouts: u32,
    pub failed: u32,
    pub cleanup_errors: u32,
    /// Highest priority recorded so far, including failures before stop.
    pub highest: u8,
    /// Final classification, available only after stop and disposal of all leases.
    pub exit: Option<u8>,
}

fn increment(count: &mut u32) {
    *count = count.saturating_add(1);
}

impl Snapshot {
    fn record(&mut self, priority: u8) {
        self.highest = self.highest.max(priority);
    }

    fn cleanup_error(&mut self) {
        increment(&mut self.cleanup_errors);
        self.record(16);
    }

    fn settle(&mut self) {
        if self.stopped_at.is_some() && self.held == 0 && self.exit.is_none() {
            // Non-explicit stops already carry a higher priority.
            if self.completed == 0 {
                self.record(7);
            }
            self.exit = Some(self.highest);
        }
    }
}

/// Unique to one admission in one pool. A released handle stays invalid.
#[must_use = "dropping a lease does not release capacity"]
pub struct Lease {
    owner: Arc<()>,
    index: usize,
    id: u64,
}

struct Slot {
    id: u64,
    phase: Phase,
    since: u64,
}

impl Slot {
    fn finish(&mut self, outcome: Outcome, stats: &mut Snapshot) {
        self.phase = Phase::Cleaning(outcome);
        let (counter, priority) = match outcome {
            Outcome::Completed => (&mut stats.completed, 0),
            Outcome::Cancelled => (&mut stats.cancelled, 7),
            Outcome::IdleTimeout => (&mut stats.idle_timeouts, 9),
            Outcome::SetupTimeout => (&mut stats.setup_timeouts, 10),
            Outcome::Failed => (&mut stats.failed, 11),
        };
        increment(counter);
        stats.record(priority);
    }
}

/// Single-owner pool with 32 slots. Hold each lease until cleanup finishes.
#[derive(Default)]
pub struct Pool {
    owner: Arc<()>,
    slots: [Option<Slot>; CAPACITY],
    last_id: u64,
    stats: Snapshot,
}

impl Pool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> Snapshot {
        self.stats
    }

    /// Inspect the last settled state without advancing time.
    pub fn phase(&self, lease: &Lease) -> Result<Phase, Error> {
        self.slots[lease.index]
            .as_ref()
            .filter(|slot| slot.id == lease.id && Arc::ptr_eq(&lease.owner, &self.owner))
            .map(|slot| slot.phase)
            .ok_or(Error::UnknownLease)
    }

    /// IDs must increase from 1 or higher. A refusal at capacity consumes
    /// its ID. A terminal outcome alone never makes a slot available.
    pub fn admit(&mut self, id: u64, now: u64) -> Result<Lease, Error> {
        self.advance(now)?;
        if self.stats.stopped_at.is_some() {
            return Err(Error::Closed);
        }
        if id <= self.last_id {
            return Err(Error::InvalidId);
        }
        self.last_id = id;
        let Some(index) = self.slots.iter().position(Option::is_none) else {
            increment(&mut self.stats.refused);
            self.stats.record(8);
            return Err(Error::Full);
        };
        self.slots[index] = Some(Slot {
            id,
            phase: Phase::Pending,
            since: now,
        });
        increment(&mut self.stats.admitted);
        self.stats.held += 1;
        self.stats.peak = self.stats.peak.max(self.stats.held);
        Ok(Lease {
            owner: self.owner.clone(),
            index,
            id,
        })
    }

    /// Reject foreign and stale handles before touching the clock. Otherwise
    /// elapsed deadlines take effect even if the requested change is invalid.
    pub fn apply(&mut self, lease: &Lease, event: Event, now: u64) -> Result<(), Error> {
        self.phase(lease)?;
        self.advance(now)?;
        // Time can change phases but cannot release or replace a slot.
        let slot = self.slots[lease.index]
            .as_mut()
            .ok_or(Error::UnknownLease)?;
        use Phase::{Active, Cleaning, Pending};
        match (slot.phase, event) {
            (Pending, Event::Activate) | (Active, Event::Progress) => {
                slot.phase = Active;
                slot.since = now;
            }
            (Active, Event::Complete) => slot.finish(Outcome::Completed, &mut self.stats),
            (Pending | Active, Event::Fail) => slot.finish(Outcome::Failed, &mut self.stats),
            (Pending | Active, Event::Cancel) => slot.finish(Outcome::Cancelled, &mut self.stats),
            (Cleaning(_), Event::Release | Event::ReleaseWithError) => {
                if event == Event::ReleaseWithError {
                    self.stats.cleanup_error();
                }
                self.slots[lease.index] = None;
                increment(&mut self.stats.released);
                self.stats.held -= 1;
                self.stats.settle();
            }
            _ => return Err(Error::InvalidTransition),
        }
        Ok(())
    }

    /// Close admission and cancel pending work. Active leases may drain
    /// unless ownership is lost. Stop never restarts the grace period.
    pub fn stop(&mut self, reason: Stop, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        if self.stats.exit.is_some() {
            return Ok(());
        }
        self.stats.stopped_at.get_or_insert(now);
        if reason == Stop::OwnershipLost {
            self.stats.record(17);
        }
        self.cancel_work(reason == Stop::OwnershipLost);
        self.stats.settle();
        Ok(())
    }

    /// Settle deadlines in chronological order, including across large jumps.
    /// Setup has five seconds, inactivity thirty, the run sixty and drain two.
    pub fn advance(&mut self, now: u64) -> Result<(), Error> {
        if now < self.stats.now {
            return Err(Error::Clock);
        }
        if self.stats.stopped_at.is_none() && now >= RUN {
            self.expire(RUN);
            self.stats.stopped_at = Some(RUN);
            self.stats.record(15);
            self.cancel_work(false);
        }
        if let Some(stop) = self.stats.stopped_at {
            // First stop is always at or before RUN, even if now is u64::MAX.
            let end = stop + GRACE;
            self.expire(now.min(end));
            if self.stats.now < end && now >= end && self.stats.held != 0 {
                self.stats.cleanup_error();
                self.cancel_work(true);
            }
        } else {
            self.expire(now);
        }
        self.stats.now = now;
        self.stats.settle();
        Ok(())
    }

    fn expire(&mut self, at: u64) {
        for slot in self.slots.iter_mut().flatten() {
            let elapsed = at - slot.since;
            match slot.phase {
                Phase::Pending if elapsed >= 5 * SECOND => {
                    slot.finish(Outcome::SetupTimeout, &mut self.stats);
                }
                Phase::Active if elapsed >= 30 * SECOND => {
                    slot.finish(Outcome::IdleTimeout, &mut self.stats);
                }
                _ => {}
            }
        }
    }

    fn cancel_work(&mut self, include_active: bool) {
        for slot in self.slots.iter_mut().flatten() {
            if slot.phase == Phase::Pending || (include_active && slot.phase == Phase::Active) {
                slot.finish(Outcome::Cancelled, &mut self.stats);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saturated_history_does_not_control_capacity_or_severity() {
        let mut pool = Pool::new();
        pool.stats.admitted = u32::MAX;
        pool.stats.cancelled = u32::MAX;
        pool.stats.released = u32::MAX;
        pool.stats.cleanup_errors = u32::MAX;
        let lease = pool.admit(9, 0).unwrap();
        pool.stop(Stop::Explicit, 1).unwrap();
        assert_eq!(pool.snapshot().held, 1);
        pool.apply(&lease, Event::ReleaseWithError, 2).unwrap();
        let stats = pool.snapshot();
        assert_eq!(stats.admitted, u32::MAX);
        assert_eq!(stats.cancelled, u32::MAX);
        assert_eq!(stats.released, u32::MAX);
        assert_eq!(stats.cleanup_errors, u32::MAX);
        assert_eq!(stats.held, 0);
        assert_eq!(stats.exit, Some(16));
    }
}
