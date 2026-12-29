//! Offline migration rehearsal. The host owns the writer and reviews both policies.
use wayvex::Target;
use wayvex::generation::{Change, Generation, Scenario, compare};
use wayvex::import::Version;
use wayvex::management::Manager;

const ORIGINAL: &[u8] = b"wayvex 1 0 0
candidate local direct
candidate stop reject
group allowed local
group denied stop
rule office host office.test allowed
default denied";

const REPLACEMENT: &str = "wayvex 2 0 0
candidate local direct
candidate stop reject
group allowed first local
group denied first stop
rule office host office.test allowed
default denied";

fn report(change: &Change) {
    let before = change.before();
    let after = change.after();
    println!("Discarding change in case {}", change.index());
    for (field, old, new) in [
        (
            "rule",
            before.rule().unwrap_or("-"),
            after.rule().unwrap_or("-"),
        ),
        ("group", before.group(), after.group()),
        (
            "candidate",
            before.candidate().unwrap_or("-"),
            after.candidate().unwrap_or("-"),
        ),
        ("reason", before.reason(), after.reason()),
    ] {
        if old != new {
            println!("  {field}: {old} -> {new}");
        }
    }
    if before.action() != after.action() {
        println!("  action: {:?} -> {:?}", before.action(), after.action());
    }
}

// This host requires v2, no warnings and no changes across its review cases.
fn review(
    owner: &mut Manager,
    active: &Generation,
    policy: &str,
    cases: &[Scenario<'_>],
) -> Option<Generation> {
    let staged = owner
        .stage(active, policy.as_bytes())
        .expect("valid fixture");
    let input = staged.imported();
    if input.version() == Version::V2 && input.warnings().is_empty() {
        match compare(active, &staged, cases) {
            Ok(changes) if changes.is_empty() => return Some(staged),
            Ok(changes) => {
                for change in changes {
                    report(&change);
                }
            }
            Err(error) => println!("Comparison failed ({error:?})"),
        }
    }
    owner.discard(active, &staged).unwrap();
    None
}

fn main() {
    let mut owner = Manager::new(ORIGINAL).unwrap();
    let original = owner.active();
    let targets = ["office.test", "lab.office.test", "other.test"]
        .map(|name| Target::parse("host", name).unwrap());
    let cases = targets.each_ref().map(|target| Scenario {
        target,
        now: 0,
        observations: &[],
    });

    // The renamed rule still admits office.test but now also admits its subdomains.
    let broad = REPLACEMENT.replace("office host office.test", "tree suffix office.test");
    assert!(review(&mut owner, &original, &broad, &cases).is_none());
    assert!(owner.active().same(&original) && owner.staged().is_none());

    let reviewed = review(&mut owner, &original, REPLACEMENT, &cases).unwrap();
    owner.activate(&original, &reviewed).unwrap();
    println!("Activated v2 generation {}", reviewed.number());

    // Restore only after confirming the old policy is still safe.
    let restored = owner.rollback(&reviewed, &original).unwrap();
    assert!(!restored.same(&original) && owner.previous().is_none());
    assert_eq!(restored.imported().version(), Version::V1);
    println!("Restored v1 generation {}", restored.number());
}
