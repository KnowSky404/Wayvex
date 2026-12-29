//! Stage a validated configuration, compare it offline, then explicitly
//! activate or discard it. Retained handles keep their original input.
//!
//! ```
//! use wayvex::{generation::Generations, import::Imported};
//! let first = b"wayvex 1 0 0\ncandidate c reject\ngroup g c\ndefault g";
//! let next = b"wayvex 2 0 0\ncandidate c direct\ngroup g first c\ndefault g";
//! let mut owner = Generations::new(Imported::parse(first).unwrap());
//! let active = owner.active();
//! let staged = owner.stage(&active, next).unwrap();
//! assert!(owner.active().same(&active));
//! owner.activate(&active, &staged).unwrap();
//! assert!(owner.active().same(&staged));
//! assert_eq!(active.number(), 1);
//! ```

mod compare;

use crate::import::{ImportError, Imported};
pub use compare::{
    Change, CompareError, Frame, Observation, ReplayError, Scenario, Step, Summary, compare, replay,
};
use std::sync::Arc;

struct Entry {
    lineage: Arc<()>,
    number: u64,
    imported: Imported,
}

/// Immutable handle. Cloning shares the same generation allocation.
#[derive(Clone)]
pub struct Generation(Arc<Entry>);

impl Generation {
    /// Owner-local sequence number. Discarded numbers are never reused.
    pub fn number(&self) -> u64 {
        self.0.number
    }

    /// Compare allocation identity even when two imports have identical bytes.
    pub fn same(&self, other: &Generation) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub fn imported(&self) -> &Imported {
        &self.0.imported
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum UpdateError {
    StaleActive,
    Occupied,
    Exhausted,
    Invalid(ImportError),
    Empty,
    StaleStage,
}

// Only the slot holds the base guard. No generation links to a predecessor.
struct Slot {
    base: Generation,
    next: Generation,
}

/// Single writer with one explicit staging slot and no retained history.
pub struct Generations {
    active: Generation,
    slot: Option<Slot>,
    last: u64,
}

impl Generations {
    #[cfg(test)]
    pub(crate) fn exhaust_numbers_for_test(&mut self) {
        self.last = u64::MAX;
    }

    pub fn new(initial: Imported) -> Self {
        Self {
            active: Generation(Arc::new(Entry {
                lineage: Arc::new(()),
                number: 1,
                imported: initial,
            })),
            slot: None,
            last: 1,
        }
    }

    pub fn active(&self) -> Generation {
        self.active.clone()
    }

    pub fn staged(&self) -> Option<Generation> {
        self.slot.as_ref().map(|slot| slot.next.clone())
    }

    fn require_active(&self, expected: &Generation) -> Result<(), UpdateError> {
        if self.active.same(expected) {
            Ok(())
        } else {
            Err(UpdateError::StaleActive)
        }
    }

    /// Import into an empty slot without changing the active generation.
    pub fn stage(&mut self, active: &Generation, bytes: &[u8]) -> Result<Generation, UpdateError> {
        self.require_active(active)?;
        if self.slot.is_some() {
            return Err(UpdateError::Occupied);
        }
        let number = self.last.checked_add(1).ok_or(UpdateError::Exhausted)?;
        let imported = Imported::parse(bytes).map_err(UpdateError::Invalid)?;
        let next = Generation(Arc::new(Entry {
            lineage: Arc::clone(&active.0.lineage),
            number,
            imported,
        }));
        self.slot = Some(Slot {
            base: active.clone(),
            next: next.clone(),
        });
        self.last = number;
        Ok(next)
    }

    fn check_slot(&self, active: &Generation, staged: &Generation) -> Result<(), UpdateError> {
        self.require_active(active)?;
        let slot = self.slot.as_ref().ok_or(UpdateError::Empty)?;
        if !slot.base.same(active) || !slot.next.same(staged) {
            return Err(UpdateError::StaleStage);
        }
        Ok(())
    }

    /// Promote exactly the reviewed allocation if both guards still match.
    pub fn activate(
        &mut self,
        active: &Generation,
        staged: &Generation,
    ) -> Result<(), UpdateError> {
        self.check_slot(active, staged)?;
        self.active = staged.clone();
        self.slot = None;
        Ok(())
    }

    /// Clear only the specified stage. Its existing handles remain readable.
    pub fn discard(&mut self, active: &Generation, staged: &Generation) -> Result<(), UpdateError> {
        self.check_slot(active, staged)?;
        self.slot = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCE: &[u8] = b"wayvex 1 0 0\ncandidate a direct\ngroup g a\ndefault g";

    #[test]
    fn final_number_is_unique_and_exhaustion_precedes_parsing() {
        let mut owner = Generations::new(Imported::parse(SOURCE).unwrap());
        let first = owner.active();
        owner.last = u64::MAX - 1;
        let last = owner.stage(&first, SOURCE).unwrap();
        assert_eq!(last.number(), u64::MAX);
        assert_eq!(owner.stage(&first, b"").err(), Some(UpdateError::Occupied));
        assert!(owner.staged().unwrap().same(&last));
        owner.discard(&first, &last).unwrap();
        assert_eq!(owner.stage(&first, b"").err(), Some(UpdateError::Exhausted));
        assert_eq!(owner.last, u64::MAX);
        assert!(owner.active().same(&first));
        assert!(owner.staged().is_none());
    }

    #[test]
    fn retained_successor_does_not_pin_its_predecessor() {
        let mut owner = Generations::new(Imported::parse(SOURCE).unwrap());
        let first = owner.active();
        let weak = Arc::downgrade(&first.0);
        let second = owner.stage(&first, SOURCE).unwrap();
        owner.activate(&first, &second).unwrap();
        drop(first);
        assert!(weak.upgrade().is_none());
        drop(owner);
        assert_eq!(second.imported().version(), crate::import::Version::V1);
    }
}
