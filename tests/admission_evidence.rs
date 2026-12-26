//! Retrospective consistency checks for one synthetic schedule (E1).
//! No observer or runtime. Completeness, immediate refusal/closure and
//! cleanup before release are assertions supplied by a future observer.

#[path = "admission_evidence/cases.rs"]
mod cases;

const CAPACITY: u8 = 32;
const REFUSED: u8 = CAPACITY + 1;
const RECOVERY: u8 = CAPACITY + 2;
const FILL: usize = 3 * CAPACITY as usize; // reserve, start, attempt
const DRAIN: usize = 2 * CAPACITY as usize; // cancel, release
const SECOND: u64 = 1_000_000_000;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Kind {
    Reserve(u8),
    Start(u8),
    Attempt(u8),
    RefusedAndClosed(u8),
    Failed(u8),
    Cancelled(u8),
    Released(u8),
    Stop,
    Quiescent,
}

#[derive(Clone, Copy)]
struct Event {
    ns: u64,
    kind: Kind,
}

// Independent cumulative observations. No wire data, labels or error strings.
#[derive(Clone, Copy, Default, Eq, PartialEq)]
struct Totals {
    lookups: u32,
    reserved: u32,
    started: u32,
    attempts: u32,
    releases: u32,
    refused: u32,
    peak: u32,
    authenticated: u32,
    queued_bytes: u64,
    sent_bytes: u64,
    unexpected: u32,
}

#[derive(Clone, Copy)]
struct Report {
    complete: bool,
    at_refusal: Totals,
    final_counts: Totals,
    live_tasks: u32,
    open_streams: u32,
    live_peers: u32,
    live_permits: u32,
    identity_leases: u32,
    exit: u8,
}

#[derive(Debug, Eq, PartialEq)]
enum Violation {
    Incomplete,
    Clock,
    Schedule,
    Deadline,
    Counters,
    Cleanup,
    Outcome,
}

fn before(start: u64, end: u64, budget: u64) -> Result<(), Violation> {
    if end.checked_sub(start).ok_or(Violation::Clock)? >= budget {
        return Err(Violation::Deadline);
    }
    Ok(())
}

// Each expected subsequence consumes its full share of the fixed-size window.
// This permits arbitrary interleaving without accepting an extra event, a
// foreign attempt or a duplicate release in place of somebody else's release.
fn reservation(fill: &[Event], id: u8) -> Result<u64, Violation> {
    use Kind::*;
    let mut events = fill
        .iter()
        .filter(|event| matches!(event.kind, Reserve(n) | Start(n) | Attempt(n) if n == id));
    let first = events.next().ok_or(Violation::Schedule)?;
    if first.kind != Reserve(id) || !events.map(|event| event.kind).eq([Start(id), Attempt(id)]) {
        return Err(Violation::Schedule);
    }
    Ok(first.ns)
}

fn check(events: &[Event], report: &Report) -> Result<(), Violation> {
    use Kind::*;
    use Violation::*;

    // Between fill and drain come refusal, failure, release, three recovery
    // observations and stop. Quiescence must be the final observation.
    if !report.complete || events.len() != FILL + 7 + DRAIN + 1 {
        return Err(Incomplete);
    }
    if events.windows(2).any(|pair| pair[0].ns > pair[1].ns) {
        return Err(Clock);
    }
    let (fill, rest) = events.split_at(FILL);
    let (middle, tail) = rest.split_at(7);
    let (drain, last) = tail.split_at(DRAIN);
    let Failed(failed) = middle[1].kind else {
        return Err(Schedule);
    };
    if !(1..=CAPACITY).contains(&failed)
        || !middle.iter().map(|e| e.kind).eq([
            RefusedAndClosed(REFUSED),
            Failed(failed),
            Released(failed),
            Reserve(RECOVERY),
            Start(RECOVERY),
            Attempt(RECOVERY),
            Stop,
        ])
        || last[0].kind != Quiescent
    {
        return Err(Schedule);
    }

    let stop = middle[6].ns;
    before(0, stop, 60 * SECOND)?;
    before(stop, last[0].ns, 2 * SECOND)?;
    for id in 1..=CAPACITY {
        let start = reservation(fill, id)?;
        let end = if id == failed { middle[1].ns } else { stop };
        before(start, end, 5 * SECOND)?;
    }
    before(middle[3].ns, stop, 5 * SECOND)?;

    // Stop fixes cancellation even if the observer records it during drain.
    for id in (1..=CAPACITY).filter(|&n| n != failed).chain([RECOVERY]) {
        let pair = drain
            .iter()
            .map(|e| e.kind)
            .filter(|kind| matches!(*kind, Cancelled(n) | Released(n) if n == id));
        if !pair.eq([Cancelled(id), Released(id)]) {
            return Err(Schedule);
        }
    }

    let full = u32::from(CAPACITY);
    let refusal = Totals {
        lookups: 1,
        reserved: full,
        started: full,
        attempts: full,
        refused: 1,
        peak: full,
        ..Totals::default()
    };
    let final_counts = Totals {
        reserved: full + 1,
        started: full + 1,
        attempts: full + 1,
        releases: full + 1,
        ..refusal
    };
    if report.at_refusal != refusal || report.final_counts != final_counts {
        return Err(Counters);
    }
    if [
        report.live_tasks,
        report.open_streams,
        report.live_peers,
        report.live_permits,
        report.identity_leases,
    ] != [0; 5]
    {
        return Err(Cleanup);
    }
    // The independent transport failure (11) outranks refusal (8) and cancellation (7).
    if report.exit != 11 {
        return Err(Outcome);
    }
    Ok(())
}
