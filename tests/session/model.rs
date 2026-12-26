//! Synthetic inputs only. This test model has no product or provider interface.

use std::sync::Arc;
use wayvex::generation::{Generation, Generations};
use wayvex::lease::{Error, Event, Lease, Phase, Pool, Snapshot, Stop};

#[derive(Clone, Copy)]
pub struct Sample {
    pub elapsed: Option<u64>,
    pub utc: Option<u64>,
    pub trust: Trust,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Trust {
    Current,
    Unknown,
    Stale,
    Revoked,
    Conflict,
    Withdrawn,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Role {
    Service,
    Peer,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Verdict {
    Pass,
    Deny,
    Unknown,
}

#[derive(Clone, Copy)]
pub enum Action<'a> {
    Observe(&'a Proof),
    Output,
    Complete,
    Cancel,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fault {
    Intent,
    Foreign,
    Untrusted,
    Rejected,
    Blocked,
    Lease(Error),
}

impl From<Error> for Fault {
    fn from(error: Error) -> Self {
        Self::Lease(error)
    }
}

pub struct Session {
    owner: Arc<()>,
    id: u64,
    index: usize,
}

// Synthetic observations can intentionally carry wrong markers or generations.
// Their originating session is fixed so tests can exercise cross-session replay.
pub struct Proof {
    owner: Arc<()>,
    id: u64,
    generation: Generation,
    role: Role,
    observed: u8,
    verdict: Verdict,
    issued: u64,
    until: u64,
}

impl Session {
    pub fn proof(
        &self,
        generation: &Generation,
        role: Role,
        observed: u8,
        verdict: Verdict,
        issued: u64,
        until: u64,
    ) -> Proof {
        Proof {
            owner: Arc::clone(&self.owner),
            id: self.id,
            generation: generation.clone(),
            role,
            observed,
            verdict,
            issued,
            until,
        }
    }
}

struct Intent {
    generation: Generation,
    service: u8,
    peer: u8,
}

// The pool owns lifecycle state. These fields only narrow what it permits.
#[derive(Clone, Copy)]
enum Evidence {
    Empty { admitted: u64 },
    Service { received: u64, until: u64 },
    Both { until: u64, progressed: bool },
}

impl Evidence {
    fn expired(self, utc: u64) -> bool {
        match self {
            Self::Empty { .. } => false,
            Self::Service { until, .. } | Self::Both { until, .. } => utc >= until,
        }
    }

    fn accept(self, intent: &Intent, proof: &Proof, utc: u64) -> Option<Self> {
        if !proof.generation.same(&intent.generation)
            || proof.verdict != Verdict::Pass
            || proof.issued > utc
            || utc >= proof.until
        {
            return None;
        }
        match (self, proof.role) {
            (Self::Empty { admitted }, Role::Service)
                if proof.observed == intent.service && proof.issued >= admitted =>
            {
                Some(Self::Service {
                    received: utc,
                    until: proof.until,
                })
            }
            (Self::Service { received, until }, Role::Peer)
                if proof.observed == intent.peer && proof.issued >= received =>
            {
                Some(Self::Both {
                    until: until.min(proof.until),
                    progressed: false,
                })
            }
            _ => None,
        }
    }
}

struct Slot {
    id: u64,
    lease: Lease,
    evidence: Evidence,
}

pub struct Run {
    owner: Arc<()>,
    intent: Intent,
    pool: Pool,
    slots: [Option<Slot>; 32],
    utc: u64,
    outputs: u32,
}

impl Run {
    pub fn new(
        owner: &Generations,
        expected: &Generation,
        allowed: bool,
        service: u8,
        peer: u8,
    ) -> Result<Self, Fault> {
        if !allowed
            || !owner.active().same(expected)
            || service == 0
            || peer == 0
            || service == peer
        {
            return Err(Fault::Intent);
        }
        Ok(Self {
            owner: Arc::new(()),
            intent: Intent {
                generation: expected.clone(),
                service,
                peer,
            },
            pool: Pool::new(),
            slots: std::array::from_fn(|_| None),
            utc: 0,
            outputs: 0,
        })
    }

    pub fn snapshot(&self) -> Snapshot {
        self.pool.snapshot()
    }

    pub fn outputs(&self) -> u32 {
        self.outputs
    }

    fn index(&self, session: &Session) -> Result<usize, Fault> {
        if Arc::ptr_eq(&session.owner, &self.owner)
            && self.slots[session.index]
                .as_ref()
                .is_some_and(|s| s.id == session.id)
        {
            Ok(session.index)
        } else {
            Err(Fault::Foreign)
        }
    }

    pub fn phase(&self, session: &Session) -> Result<Phase, Fault> {
        let slot = self.slots[self.index(session)?]
            .as_ref()
            .ok_or(Fault::Foreign)?;
        Ok(self.pool.phase(&slot.lease)?)
    }

    fn abort(&mut self) -> Result<(), Fault> {
        self.pool
            .stop(Stop::OwnershipLost, self.pool.snapshot().now)?;
        Err(Fault::Untrusted)
    }

    fn settle(&mut self, elapsed: Option<u64>) -> Result<(), Fault> {
        match elapsed {
            Some(now) if now >= self.pool.snapshot().now => Ok(self.pool.advance(now)?),
            _ => self.abort(),
        }
    }

    pub fn advance(&mut self, time: Sample) -> Result<(), Fault> {
        self.settle(time.elapsed)?;
        let Some(utc) = time.utc else {
            return self.abort();
        };
        if utc < self.utc || time.trust != Trust::Current {
            return self.abort();
        }
        self.utc = utc;
        let now = self.pool.snapshot().now;
        for slot in self.slots.iter().flatten() {
            if slot.evidence.expired(utc)
                && !matches!(self.pool.phase(&slot.lease)?, Phase::Cleaning(_))
            {
                self.pool.apply(&slot.lease, Event::Fail, now)?;
            }
        }
        Ok(())
    }

    pub fn stop(&mut self, reason: Stop, time: Sample) -> Result<(), Fault> {
        self.advance(time)?;
        Ok(self.pool.stop(reason, self.pool.snapshot().now)?)
    }

    pub fn admit(&mut self, id: u64, time: Sample) -> Result<Session, Fault> {
        self.advance(time)?;
        let lease = self.pool.admit(id, self.pool.snapshot().now)?;
        // Admission creates exactly one slot, disposal clears exactly one.
        let index = self
            .slots
            .iter()
            .position(Option::is_none)
            .expect("pool capacity");
        self.slots[index] = Some(Slot {
            id,
            lease,
            evidence: Evidence::Empty { admitted: self.utc },
        });
        Ok(Session {
            owner: Arc::clone(&self.owner),
            id,
            index,
        })
    }

    pub fn apply(
        &mut self,
        session: &Session,
        action: Action<'_>,
        time: Sample,
    ) -> Result<(), Fault> {
        let index = self.index(session)?;
        self.advance(time)?;
        let slot = self.slots[index].as_mut().ok_or(Fault::Foreign)?;
        let phase = self.pool.phase(&slot.lease)?;
        if matches!(phase, Phase::Cleaning(_)) {
            return Err(Fault::Blocked);
        }
        let now = self.pool.snapshot().now;
        match action {
            Action::Observe(proof) => {
                if !Arc::ptr_eq(&proof.owner, &self.owner) || proof.id != slot.id {
                    return Err(Fault::Foreign);
                }
                let Some(next) = slot.evidence.accept(&self.intent, proof, self.utc) else {
                    self.pool.apply(&slot.lease, Event::Fail, now)?;
                    return Err(Fault::Rejected);
                };
                if matches!(next, Evidence::Both { .. }) {
                    self.pool.apply(&slot.lease, Event::Activate, now)?;
                }
                slot.evidence = next;
            }
            Action::Output if phase == Phase::Active => {
                let Evidence::Both { progressed, .. } = &mut slot.evidence else {
                    return Err(Fault::Blocked);
                };
                self.pool.apply(&slot.lease, Event::Progress, now)?;
                *progressed = true;
                self.outputs = self.outputs.saturating_add(1);
            }
            Action::Complete
                if phase == Phase::Active
                    && matches!(
                        slot.evidence,
                        Evidence::Both {
                            progressed: true,
                            ..
                        }
                    ) =>
            {
                self.pool.apply(&slot.lease, Event::Complete, now)?;
            }
            Action::Cancel => self.pool.apply(&slot.lease, Event::Cancel, now)?,
            _ => return Err(Fault::Blocked),
        }
        Ok(())
    }

    pub fn dispose(&mut self, session: &Session, clean: bool, elapsed: u64) -> Result<(), Fault> {
        let index = self.index(session)?;
        self.settle(Some(elapsed))?;
        let slot = self.slots[index].as_ref().ok_or(Fault::Foreign)?;
        let event = if clean {
            Event::Release
        } else {
            Event::ReleaseWithError
        };
        self.pool.apply(&slot.lease, event, elapsed)?;
        self.slots[index] = None;
        Ok(())
    }
}
