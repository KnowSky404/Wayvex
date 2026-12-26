use super::Generation;
use crate::{
    Action, Target,
    import::{Outcome, Version},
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

fn check_budget(left: usize, right: usize, cases: &[Scenario<'_>]) -> Result<(), CompareError> {
    use CompareError::Limit;
    let work = left
        .checked_add(right)
        .and_then(|size| size.checked_mul(cases.len()))
        .ok_or(Limit)?;
    if cases.len() > 64 || work > 16_777_216 {
        return Err(Limit);
    }
    let mut count = 0usize;
    let mut bytes = 0usize;
    for case in cases {
        let len = case.observations.len();
        count = count.checked_add(len).ok_or(Limit)?;
        if len > 4096 || count > 16_384 {
            return Err(Limit);
        }
        for observation in case.observations {
            bytes = bytes.checked_add(observation.route.len()).ok_or(Limit)?;
            if bytes > 1_048_576 {
                return Err(Limit);
            }
        }
    }
    Ok(())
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
    use CompareError::*;
    if !Arc::ptr_eq(&left.0.lineage, &right.0.lineage) {
        return Err(Foreign);
    }
    let (left, right) = (left.imported(), right.imported());
    check_budget(left.source_len(), right.source_len(), cases)?;
    if cases.is_empty() {
        return Ok(Vec::new());
    }

    let latency = left.version() == Version::V2 && right.version() == Version::V2;
    let before = left.prepare()?;
    let after = right.prepare()?;
    let mut changes = Vec::new();
    for (index, case) in cases.iter().enumerate() {
        let mut samples = BTreeMap::new();
        for sample in case.observations {
            if samples.insert(sample.route, sample).is_some() {
                return Err(Duplicate(index));
            }
            if !before.is_route(sample.route) || !after.is_route(sample.route) {
                return Err(BadRoute(index));
            }
            if sample.at > case.now {
                return Err(Future(index));
            }
            if !latency && sample.latency_ms.is_some() {
                return Err(UnsupportedLatency(index));
            }
        }
        let a = before.explain(case, &samples, index);
        let b = after.explain(case, &samples, index);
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
            assert_eq!(check_budget(left, right, &cases), Err(CompareError::Limit));
        }
    }
}
