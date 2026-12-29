//! Local management through public handles only.
use wayvex::Action::{Direct, Reject};
use wayvex::generation::{Generation, Scenario, UpdateError::*, compare};
use wayvex::import::{ErrorKind, Version};
use wayvex::management::{Manager, RollbackError::*};
use wayvex::{Action, Target};

const V1: &[u8] = b"wayvex 1 0 0\ncandidate a reject\ngroup g a\ndefault g\n";
const V2: &[u8] = b"wayvex 2 0 0\ncandidate a direct\ngroup g first a\ndefault g\n";

fn action(handle: &Generation, target: &Target) -> Action {
    handle.imported().view().unwrap().explain(target).action()
}

#[test]
fn migration_matches_review_and_rollback_cannot_reuse_old_authority() {
    let mut manager = Manager::new(V1).unwrap();
    let first = manager.active();
    let target = Target::parse("host", "demo.test").unwrap();
    let reader = first.imported().view().unwrap();
    assert!(manager.previous().is_none());
    assert_eq!(manager.rollback(&first, &first).err(), Some(NoPrevious));

    let next = manager.stage(&first, V2).unwrap();
    let cases = [Scenario {
        target: &target,
        now: 0,
        observations: &[],
    }];
    let changes = compare(&first, &next, &cases).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].before().action(), Reject);
    assert_eq!(changes[0].after().action(), Direct);
    assert_eq!(action(&manager.active(), &target), Reject);
    assert!(manager.staged().unwrap().same(&next));
    manager.activate(&first, &next).unwrap();
    assert!(manager.active().same(&next));
    assert_eq!(action(&manager.active(), &target), Direct);
    assert!(manager.previous().unwrap().same(&first));
    assert!(manager.staged().is_none());

    let restored = manager.rollback(&next, &first).unwrap();
    assert!(manager.active().same(&restored));
    assert_eq!(restored.number(), 3);
    assert!(!restored.same(&first));
    assert_eq!(restored.imported().version(), Version::V1);
    assert_eq!(action(&restored, &target), Reject);
    assert!(compare(&restored, &first, &cases).unwrap().is_empty());
    assert!(manager.staged().is_none());
    assert!(manager.previous().is_none());
    assert_eq!(manager.rollback(&restored, &next).err(), Some(NoPrevious));
    assert_eq!(manager.stage(&first, V2).err(), Some(StaleActive));
    drop(manager);
    assert_eq!(reader.explain(&target).action(), Reject);
    assert_eq!(action(&next, &target), Direct);
}

#[test]
fn foreign_stale_and_occupied_guards_preserve_all_slots() {
    let mut manager = Manager::new(V1).unwrap();
    let first = manager.active();
    let second = manager.stage(&first, V2).unwrap();
    manager.activate(&first, &second).unwrap();
    let mut other = Manager::new(V1).unwrap();
    let foreign = other.active();
    let same_number = other.stage(&foreign, V2).unwrap();
    other.activate(&foreign, &same_number).unwrap();
    assert_eq!(
        manager.rollback(&second, &foreign).err(),
        Some(StalePrevious)
    );
    assert_eq!(manager.stage(&same_number, V1).err(), Some(StaleActive));

    let discarded = manager.stage(&second, V1).unwrap();
    manager.discard(&second, &discarded).unwrap();
    let pending = manager.stage(&second, V1).unwrap();
    assert_eq!(manager.activate(&second, &discarded), Err(StaleStage));
    assert_eq!(manager.discard(&second, &discarded), Err(StaleStage));
    assert_eq!(manager.stage(&second, b"").err(), Some(Occupied));
    assert_eq!(
        manager.rollback(&same_number, &first).err(),
        Some(Update(StaleActive))
    );
    assert_eq!(
        manager.rollback(&second, &first).err(),
        Some(Update(Occupied))
    );
    assert!(manager.active().same(&second));
    assert!(manager.staged().unwrap().same(&pending));
    assert!(manager.previous().unwrap().same(&first));
    manager.discard(&second, &pending).unwrap();
    assert_eq!(manager.rollback(&second, &first).unwrap().number(), 5);
}

#[test]
fn same_version_and_downgrade_require_activation_and_replace_only_one_predecessor() {
    let mut manager = Manager::new(V2).unwrap();
    let original = manager.active();
    let identical = manager.stage(&original, V2).unwrap();
    assert!(manager.active().same(&original));
    manager.activate(&original, &identical).unwrap();
    let older = manager.stage(&identical, V1).unwrap();
    assert!(manager.active().same(&identical));
    assert!(manager.previous().unwrap().same(&original));
    manager.activate(&identical, &older).unwrap();
    assert_eq!(
        manager.rollback(&older, &original).err(),
        Some(StalePrevious)
    );
    assert!(manager.previous().unwrap().same(&identical));
    let restored = manager.rollback(&older, &identical).unwrap();
    assert_eq!(restored.imported().version(), Version::V2);
    assert_eq!(restored.number(), 4);
}

#[test]
fn literal_size_limit_and_bad_imports_do_not_consume_history_or_numbers() {
    let mut input = V1.to_vec();
    input.resize(1_048_576, b' ');
    let mut manager = Manager::new(&input).unwrap();
    let first = manager.active();
    let next = manager.stage(&first, V2).unwrap();
    manager.activate(&first, &next).unwrap();
    input.push(b' ');
    for (bad, kind) in [
        (input.as_slice(), ErrorKind::TooLarge),
        (b"\xffMARKER", ErrorKind::InvalidUtf8),
        (b"wayvex 01 0 0\nMARKER", ErrorKind::UnsupportedVersion),
        (b"wayvex 3 0 0\nMARKER", ErrorKind::UnsupportedVersion),
        (b"wayvex 1 0 0\nMARKER", ErrorKind::InvalidV1),
        (
            b"wayvex 2 0 0\ngroup g first MARKER\ndefault g",
            ErrorKind::InvalidReferences,
        ),
    ] {
        let error = Manager::new(bad).err().unwrap();
        assert_eq!(error.kind(), kind);
        assert!(!format!("{error:?}").contains("MARKER"));
        assert_eq!(manager.stage(&next, bad).err(), Some(Invalid(error)));
        assert!(manager.active().same(&next));
        assert!(manager.staged().is_none());
        assert!(manager.previous().unwrap().same(&first));
    }
    assert_eq!(manager.rollback(&next, &first).unwrap().number(), 3);
}
