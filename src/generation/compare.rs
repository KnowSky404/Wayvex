use super::Generation;
use crate::{
    Action, Target,
    import::{CaseSamples, EvaluationBuffers, Outcome, Version},
};
use std::{collections::BTreeMap, sync::Arc};

/// One synthetic route sample. Times are unsigned seconds.
pub struct Observation<'a> {
    pub route: &'a str,
    pub at: u64,
    pub up: bool,
    pub latency_ms: Option<u64>,
}

/// The entire observation set for one independent evaluation of both sides.
pub struct Scenario<'a> {
    pub target: &'a Target,
    pub now: u64,
    pub observations: &'a [Observation<'a>],
}

/// Indexed errors identify the first failing case, starting at zero.
#[derive(Debug, Eq, PartialEq)]
pub enum CompareError {
    Foreign,
    Limit,
    InvalidPlan,
    Duplicate(usize),
    BadRoute(usize),
    Future(usize),
    UnsupportedLatency(usize),
    UnusableDefault(usize),
}

/// An owned decision with no target, source data or generation handles.
#[derive(Eq, PartialEq)]
pub struct Summary {
    rule: Option<String>,
    group: String,
    candidate: Option<String>,
    action: Action,
    reason: &'static str,
}

impl Summary {
    pub(crate) fn from_outcome(outcome: Outcome<'_>) -> Self {
        Self {
            rule: outcome.rule().map(str::to_owned),
            group: outcome.group().to_owned(),
            candidate: outcome.candidate().map(str::to_owned),
            action: outcome.action(),
            reason: outcome.reason(),
        }
    }

    pub fn rule(&self) -> Option<&str> {
        self.rule.as_deref()
    }
    pub fn group(&self) -> &str {
        &self.group
    }
    pub fn candidate(&self) -> Option<&str> {
        self.candidate.as_deref()
    }
    pub fn action(&self) -> Action {
        self.action
    }
    pub fn reason(&self) -> &'static str {
        self.reason
    }
}

/// One differing case. The index refers to the original input slice.
pub struct Change {
    index: usize,
    before: Summary,
    after: Summary,
}

impl Change {
    pub fn index(&self) -> usize {
        self.index
    }
    pub fn before(&self) -> &Summary {
        &self.before
    }
    pub fn after(&self) -> &Summary {
        &self.after
    }
}

const MAX_CASES: usize = 64;

fn check_budget<'a>(
    left: usize,
    right: usize,
    cases: impl ExactSizeIterator<Item = &'a [Observation<'a>]>,
) -> Result<(), CompareError> {
    use CompareError::Limit;
    let work = left
        .checked_add(right)
        .and_then(|size| size.checked_mul(cases.len()))
        .ok_or(Limit)?;
    if cases.len() > MAX_CASES || work > 16_777_216 {
        return Err(Limit);
    }
    let mut count = 0usize;
    let mut bytes = 0usize;
    for observations in cases {
        let len = observations.len();
        count = count.checked_add(len).ok_or(Limit)?;
        if len > 4096 || count > 16_384 {
            return Err(Limit);
        }
        for observation in observations {
            bytes = bytes.checked_add(observation.route.len()).ok_or(Limit)?;
            if bytes > 1_048_576 {
                return Err(Limit);
            }
        }
    }
    Ok(())
}

fn validate_samples<'a>(
    observations: &'a [Observation<'a>],
    now: u64,
    index: usize,
    latency: bool,
    is_route: impl Fn(&str) -> bool,
) -> Result<CaseSamples<'a>, CompareError> {
    use CompareError::*;
    let mut samples = BTreeMap::new();
    for sample in observations {
        if samples.insert(sample.route, sample).is_some() {
            return Err(Duplicate(index));
        }
        if !is_route(sample.route) {
            return Err(BadRoute(index));
        }
        if sample.at > now {
            return Err(Future(index));
        }
        if !latency && sample.latency_ms.is_some() {
            return Err(UnsupportedLatency(index));
        }
    }
    Ok(CaseSamples::new(samples))
}

/// Return only changes, in case order. An error discards the entire result.
///
/// Each case replaces both sample maps and the evaluation time. Omitted
/// routes have no sample. Supply only routes shared by both configurations
/// and supply latency only when both versions are v2.
pub fn compare(
    left: &Generation,
    right: &Generation,
    cases: &[Scenario<'_>],
) -> Result<Vec<Change>, CompareError> {
    use CompareError::Foreign;
    if !Arc::ptr_eq(&left.0.lineage, &right.0.lineage) {
        return Err(Foreign);
    }
    let (left, right) = (left.imported(), right.imported());
    check_budget(
        left.source_len(),
        right.source_len(),
        cases.iter().map(|c| c.observations),
    )?;
    if cases.is_empty() {
        return Ok(Vec::new());
    }

    let latency = left.version() == Version::V2 && right.version() == Version::V2;
    let before = left.prepare()?;
    let after = right.prepare()?;
    // Each side returns an owned summary before the other reuses the storage.
    let mut buffers = EvaluationBuffers::default();
    let mut changes = Vec::new();
    for (index, case) in cases.iter().enumerate() {
        let samples = validate_samples(case.observations, case.now, index, latency, |id| {
            before.is_route(id) && after.is_route(id)
        })?;
        let a = before
            .for_target(case.target)
            .explain(case.now, &samples, index, &mut buffers);
        let b = after
            .for_target(case.target)
            .explain(case.now, &samples, index, &mut buffers);
        let (a, b) = (a?, b?);
        if a != b {
            changes.push(Change {
                index,
                before: a,
                after: b,
            });
        }
    }
    Ok(changes)
}

/// Complete synthetic route observations at one instant in unsigned seconds.
/// An omitted route has no sample, even if it was healthy in the previous frame.
pub struct Frame<'a> {
    pub now: u64,
    pub observations: &'a [Observation<'a>],
}

/// One owned result, in input order. A decision describes policy only.
pub struct Step {
    /// Zero-based frame index.
    pub index: usize,
    pub now: u64,
    /// None means the default was unusable, invalidating this entire view.
    /// An unavailable matched group instead has a summary with Action::Unavailable.
    pub decision: Option<Summary>,
}

/// Invalid input discards the entire replay.
#[derive(Debug, PartialEq, Eq)]
pub enum ReplayError {
    /// Index of the first frame earlier than its predecessor.
    BackwardTime(usize),
    /// Same limits and observation validation as generation comparison.
    Invalid(CompareError),
}

/// Evaluate one target on one immutable generation across up to 64 frames.
/// Equal timestamps are allowed. Each frame replaces all observations.
/// No probes, retries, or changes to the generation occur.
///
/// ```
/// use wayvex::{Target, generation::{Frame, Generations, Observation, replay}, import::Imported};
/// let policy = b"wayvex 1 10 5\ncandidate a route 10 up\ncandidate b route 10 up\ngroup pool a b\ndefault pool";
/// let generation = Generations::new(Imported::parse(policy).unwrap()).active();
/// let target = Target::parse("host", "demo.test").unwrap();
/// let samples = [
///     Observation { route: "a", at: 10, up: true, latency_ms: None },
///     Observation { route: "b", at: 12, up: true, latency_ms: None },
/// ];
/// let frames = [15, 16, 18].map(|now| Frame { now, observations: &samples });
/// let steps = replay(&generation, &target, &frames).unwrap();
/// assert_eq!(steps[0].decision.as_ref().unwrap().candidate(), Some("a"));
/// assert_eq!(steps[1].decision.as_ref().unwrap().candidate(), Some("b"));
/// assert!(steps[2].decision.is_none());
/// ```
pub fn replay(
    generation: &Generation,
    target: &Target,
    frames: &[Frame<'_>],
) -> Result<Vec<Step>, ReplayError> {
    use ReplayError::Invalid;
    if frames.is_empty() {
        return Ok(Vec::new());
    }
    let input = generation.imported();
    check_budget(input.source_len(), 0, frames.iter().map(|f| f.observations)).map_err(Invalid)?;
    let plan = input.prepare().map_err(Invalid)?;
    let query = plan.for_target(target);
    let latency = input.version() == Version::V2;
    let mut buffers = EvaluationBuffers::default();
    let mut steps = Vec::with_capacity(frames.len());
    for (index, frame) in frames.iter().enumerate() {
        if index > 0 && frame.now < frames[index - 1].now {
            return Err(ReplayError::BackwardTime(index));
        }
        let samples = validate_samples(frame.observations, frame.now, index, latency, |id| {
            plan.is_route(id)
        })
        .map_err(Invalid)?;
        let decision = match query.explain(frame.now, &samples, index, &mut buffers) {
            Ok(summary) => Some(summary),
            Err(CompareError::UnusableDefault(_)) => None,
            Err(error) => return Err(Invalid(error)),
        };
        steps.push(Step {
            index,
            now: frame.now,
            decision,
        });
    }
    Ok(steps)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn work_budget_rejects_arithmetic_overflow() {
        let target = Target::parse("host", "test.example").unwrap();
        let case = || Scenario {
            target: &target,
            now: 0,
            observations: &[],
        };
        let cases = [case(), case()];
        for (left, right) in [(usize::MAX, 1), (usize::MAX / 2, 1)] {
            assert_eq!(
                check_budget(left, right, cases.iter().map(|c| c.observations)),
                Err(CompareError::Limit)
            );
        }
    }
}
