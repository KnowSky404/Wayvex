//! In-process policy management for a trusted embedding host.
//!
//! Keep the writer private. Pass immutable generations to readers. Before
//! activation, check the input version, warnings and representative decisions.
//! A migration supplies a complete new policy, without automatic conversion.
//!
//! ```
//! use wayvex::{management::Manager, import::Version, Target, Action};
//!
//! let mut owner = Manager::new(b"wayvex 1 0 0\ncandidate x reject\ngroup g x\ndefault g").unwrap();
//! let original = owner.active();
//! let next = owner.stage(&original,
//!     b"wayvex 2 0 0\ncandidate x reject\ngroup g first x\ndefault g").unwrap();
//! assert_eq!(next.imported().version(), Version::V2);
//! let target = Target::parse("host", "demo.test").unwrap();
//! let view = next.imported().view().unwrap();
//! assert_eq!(view.explain(&target).action(), Action::Reject);
//! owner.activate(&original, &next).unwrap();
//! let restored = owner.rollback(&next, &original).unwrap();
//! assert_eq!(restored.imported().version(), Version::V1);
//! assert!(!restored.same(&original));
//! ```
//!
//! Shared access cannot publish a replacement.
//!
//! ```compile_fail,E0596
//! use wayvex::management::Manager;
//! fn replace(reader: &Manager, bytes: &[u8]) {
//!     let current = reader.active();
//!     reader.stage(&current, bytes).unwrap();
//! }
//! ```
//!
//! A writer cannot be duplicated.
//!
//! ```compile_fail,E0277
//! use wayvex::management::Manager;
//! fn require_clone<T: Clone>() {}
//! require_clone::<Manager>();
//! ```

use crate::generation::{Generation, Generations, UpdateError};
use crate::import::{ImportError, Imported};

/// A rejected rollback leaves all managed generations unchanged.
#[derive(Debug, Eq, PartialEq)]
pub enum RollbackError {
    /// A generation guard, capacity or import check failed.
    Update(UpdateError),
    /// No activation yet, or the previous rollback consumed its checkpoint.
    NoPrevious,
    /// The supplied checkpoint is not the one held by this manager.
    StalePrevious,
}

/// Single writer with one staging slot and one rollback checkpoint.
/// This is an ownership boundary within safe Rust, not process isolation.
pub struct Manager {
    generations: Generations,
    previous: Option<Generation>,
}

impl Manager {
    /// Validate a complete v1 or v2 policy before creating its owner.
    pub fn new(bytes: &[u8]) -> Result<Self, ImportError> {
        Ok(Self {
            generations: Generations::new(Imported::parse(bytes)?),
            previous: None,
        })
    }

    /// Snapshot the current policy. Readers must refresh after publication.
    pub fn active(&self) -> Generation {
        self.generations.active()
    }

    /// Return the pending generation, if any.
    pub fn staged(&self) -> Option<Generation> {
        self.generations.staged()
    }

    /// Return the only checkpoint eligible for rollback.
    pub fn previous(&self) -> Option<Generation> {
        self.previous.clone()
    }

    /// Validate up to 1 MiB against the exact current handle without publishing.
    pub fn stage(&mut self, active: &Generation, bytes: &[u8]) -> Result<Generation, UpdateError> {
        self.generations.stage(active, bytes)
    }

    /// Discard the exact pending generation without consuming a checkpoint.
    pub fn discard(&mut self, active: &Generation, staged: &Generation) -> Result<(), UpdateError> {
        self.generations.discard(active, staged)
    }

    /// Publish the reviewed generation and replace the previous checkpoint.
    pub fn activate(
        &mut self,
        active: &Generation,
        staged: &Generation,
    ) -> Result<(), UpdateError> {
        self.generations.activate(active, staged)?;
        self.previous = Some(active.clone());
        Ok(())
    }

    /// Revalidate and publish the checkpoint under a fresh identity.
    /// Explicitly discard pending work first. A successful restore consumes
    /// the checkpoint and cannot be used to toggle back to the failed policy.
    pub fn rollback(
        &mut self,
        active: &Generation,
        previous: &Generation,
    ) -> Result<Generation, RollbackError> {
        use RollbackError::{NoPrevious, StalePrevious, Update};
        if !self.active().same(active) {
            return Err(Update(UpdateError::StaleActive));
        }
        if self.staged().is_some() {
            return Err(Update(UpdateError::Occupied));
        }
        let checkpoint = self.previous.as_ref().ok_or(NoPrevious)?;
        if !checkpoint.same(previous) {
            return Err(StalePrevious);
        }
        let restored = self
            .generations
            .stage(active, checkpoint.imported().source_bytes())
            .map_err(Update)?;
        // Exclusive access keeps both guards valid between these operations.
        self.generations
            .activate(active, &restored)
            .map_err(Update)?;
        self.previous = None;
        Ok(restored)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhausted_rollback_keeps_both_identities() {
        let source = b"wayvex 1 0 0\ncandidate x reject\ngroup g x\ndefault g";
        let mut owner = Manager::new(source).unwrap();
        let old = owner.active();
        let current = owner.stage(&old, source).unwrap();
        owner.activate(&old, &current).unwrap();
        owner.generations.exhaust_numbers_for_test();
        assert_eq!(
            owner.rollback(&current, &old).err(),
            Some(RollbackError::Update(UpdateError::Exhausted))
        );
        assert!(owner.active().same(&current));
        assert!(owner.previous().unwrap().same(&old));
        assert!(owner.staged().is_none());
    }
}
