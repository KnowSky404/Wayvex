//! Compile validated choices once, visiting each membership edge iteratively.

use super::syntax::{self, Body, Candidate, Item, Mode, Predicate, Row};
use super::{Diagnostic, ErrorKind, ImportError, Outcome, Severity};
use crate::{Action, Target, lint, strategy};
use ErrorKind::InvalidGraph;
use std::collections::BTreeMap;
use std::ops::Range;

impl Predicate {
    #[inline]
    fn matches(&self, target: &Target) -> bool {
        match self {
            Self::Exact(exact) => exact.0 == target.0,
            Self::Pattern(pattern) => pattern.matches(target),
        }
    }

    fn covers(&self, later: &Self) -> bool {
        match (self, later) {
            (_, Self::Exact(target)) => self.matches(target),
            (Self::Pattern(a), Self::Pattern(b)) => a.covers(b),
            (Self::Exact(target), Self::Pattern(pattern)) => pattern.singleton_matches(target),
        }
    }
}

impl Row<'_> {
    fn declaration(&self) -> lint::Declaration<'_> {
        use lint::Kind;
        let kind = match &self.item {
            Item::Candidate { id, .. } => Kind::Candidate { id },
            Item::Group { id, members, .. } => Kind::Group { id, members },
            Item::Rule { id, group, .. } => Kind::Rule { id, group },
            Item::Default { group } => Kind::Default { group },
        };
        lint::Declaration {
            line: self.line,
            kind,
        }
    }
}

pub(super) struct Rule {
    row: usize,
    predicate: Predicate,
    group: usize,
}

fn proofs(
    rows: &[Row<'_>],
    mut covers: impl FnMut(&Predicate, &Predicate) -> bool,
) -> Vec<lint::Coverage> {
    // Never materialize all pairs. Indices include non-rule declarations.
    let mut witnesses = Vec::new();
    let mut earlier = Vec::new();
    for (later, row) in rows.iter().enumerate() {
        let Item::Rule { predicate, .. } = &row.item else {
            continue;
        };
        if let Some(&(first, _)) = earlier.iter().find(|&&(_, prev)| covers(prev, predicate)) {
            witnesses.push(lint::Coverage {
                earlier: first,
                later,
            });
        }
        earlier.push((later, predicate));
    }
    witnesses
}

#[derive(Clone)]
struct Choice {
    candidate: Option<usize>,
    action: Action,
    reason: &'static str,
    latency: Option<u64>,
    examined: Range<usize>,
}

impl Choice {
    fn available(&self) -> bool {
        self.action != Action::Unavailable
    }

    fn leaf(id: usize, value: &Candidate, now: u64, max_age: u64) -> Result<Self, ErrorKind> {
        let (action, reason, latency) = match value {
            Candidate::Direct => (Action::Direct, "explicit-direct", None),
            Candidate::Reject => (Action::Reject, "explicit-reject", None),
            Candidate::Route(None) => (Action::Unavailable, "missing", None),
            Candidate::Route(Some(sample)) => {
                let age = now.checked_sub(sample.at).ok_or(InvalidGraph)?;
                if age > max_age {
                    (Action::Unavailable, "stale", sample.latency)
                } else if !sample.up {
                    (Action::Unavailable, "down", sample.latency)
                } else {
                    (Action::Route, "fresh-up", sample.latency)
                }
            }
        };
        Ok(Self {
            candidate: Some(id),
            action,
            reason,
            latency,
            examined: 0..0,
        })
    }
}

fn select<'a>(
    mode: Mode<'_>,
    members: &[&'a str],
    children: &[usize],
    choices: &[Option<Choice>],
    imported: Option<&Choice>,
    inputs: &mut Vec<strategy::Member<'a>>,
) -> Result<Choice, ErrorKind> {
    let child = |i: usize| choices[children[i]].as_ref().ok_or(InvalidGraph);
    let propagate = |i, examined| {
        let mut result = child(i)?.clone();
        result.examined = examined;
        Ok(result)
    };
    let strategy = match mode {
        Mode::First => {
            // The topology already validates every edge. Only inspect the prefix
            // through the winner, or propagate the first failure on exhaustion.
            for i in 0..children.len() {
                let choice = child(i)?;
                if choice.available() {
                    return propagate(i, 0..i + 1);
                }
            }
            return propagate(0, 0..children.len());
        }
        Mode::Explicit(id) => {
            // B03 already resolved the unique member on import. Its position is
            // immutable, but the selected child's outcome belongs to this frame.
            if let Some(pin) = imported {
                return propagate(pin.examined.start, pin.examined.clone());
            }
            strategy::Strategy::Explicit(id)
        }
        Mode::Latency => strategy::Strategy::MinLatency,
    };

    inputs.clear();
    inputs.reserve(members.len());
    for (i, id) in members.iter().enumerate() {
        let choice = child(i)?;
        inputs.push(strategy::Member {
            id,
            available: choice.available(),
            latency_ms: choice.latency,
        });
    }
    let selected = strategy::choose(strategy, inputs).map_err(|_| InvalidGraph)?;
    match selected.winner {
        Some(i) => propagate(i, selected.examined),
        // An unavailable explicit selection propagates its own failure only.
        None if matches!(mode, Mode::Explicit(_)) => {
            propagate(selected.examined.start, selected.examined)
        }
        None => Ok(Choice {
            candidate: None,
            action: Action::Unavailable,
            reason: "no-eligible-latency",
            latency: None,
            examined: selected.examined,
        }),
    }
}

// Resolve each membership once, preserving declaration order across frames.
struct Topology {
    order: Vec<usize>,
    children: Vec<Vec<usize>>,
}

// Resolve forward references only after B04 has rejected ambiguous declarations.
fn resolve(body: &Body<'_>, ids: &BTreeMap<&str, usize>) -> Result<Topology, ErrorKind> {
    let mut order = Vec::with_capacity(body.rows.len());
    let mut children = vec![Vec::new(); body.rows.len()];
    let mut pending = vec![0; body.rows.len()];
    let mut parents = vec![Vec::new(); body.rows.len()];
    let mut ready = Vec::new();
    for (index, row) in body.rows.iter().enumerate() {
        match &row.item {
            Item::Candidate { .. } => {
                ready.push(index);
            }
            Item::Group { mode, members, .. } => {
                if members.is_empty() {
                    return Err(InvalidGraph);
                }
                children[index].reserve_exact(members.len());
                for &member in members {
                    let child = *ids.get(member).ok_or(InvalidGraph)?;
                    // Each group adds all its edges together, so a repeated
                    // child still has this group as its most recent parent.
                    if parents[child].last() == Some(&index) {
                        return Err(InvalidGraph);
                    }
                    if matches!(mode, Mode::Latency)
                        && !matches!(
                            body.rows[child].item,
                            Item::Candidate {
                                value: Candidate::Route(_),
                                ..
                            }
                        )
                    {
                        return Err(InvalidGraph);
                    }
                    parents[child].push(index);
                    children[index].push(child);
                }
                pending[index] = members.len();
            }
            _ => {}
        }
    }

    while let Some(child) = ready.pop() {
        order.push(child);
        for &parent in &parents[child] {
            pending[parent] -= 1;
            if pending[parent] == 0 {
                ready.push(parent);
            }
        }
    }
    if pending.iter().any(|&n| n != 0) {
        return Err(InvalidGraph);
    }
    Ok(Topology { order, children })
}

#[derive(Default)]
pub(crate) struct EvaluationBuffers<'a> {
    choices: Vec<Option<Choice>>,
    inputs: Vec<strategy::Member<'a>>,
}

// Ordinary imports read file observations. A scenario supplies a complete
// replacement, including missing entries, without mutating the parsed body.
fn evaluate<'a>(
    body: &Body<'a>,
    topology: &Topology,
    now: u64,
    scenario: Option<(&Plan, &super::scenario::Samples<'_>)>,
    buffers: &mut EvaluationBuffers<'a>,
) -> Result<(), ErrorKind> {
    let EvaluationBuffers { choices, inputs } = buffers;
    // Drop undersized storage before allocating for a larger second policy.
    // Otherwise reuse only capacity, never a previous frame's choices.
    if choices.capacity() < body.rows.len() {
        *choices = Vec::new();
    } else {
        choices.clear();
    }
    choices.resize(body.rows.len(), None);
    for &index in &topology.order {
        let choice = match &body.rows[index].item {
            Item::Candidate { id, value } => {
                let replacement;
                let candidate = match (value, scenario) {
                    (Candidate::Route(_), Some((_, map))) => {
                        replacement =
                            Candidate::Route(map.get(id).map(|s| super::syntax::Sample {
                                at: s.at,
                                up: s.up,
                                latency: s.latency_ms,
                            }));
                        &replacement
                    }
                    _ => value,
                };
                Choice::leaf(index, candidate, now, body.max_age)?
            }
            Item::Group { mode, members, .. } => select(
                *mode,
                members,
                &topology.children[index],
                choices,
                scenario.and_then(|(plan, _)| plan.choices[index].as_ref()),
                inputs,
            )?,
            _ => return Err(InvalidGraph),
        };
        choices[index] = Some(choice);
    }
    Ok(())
}

pub(super) struct Plan {
    pub(super) source: Box<str>,
    names: Vec<std::range::Range<usize>>,
    choices: Vec<Option<Choice>>,
    rules: Vec<Rule>,
    default: usize,
}

impl Plan {
    pub(super) fn compile(input: &str) -> Result<(Self, Vec<Diagnostic>), ImportError> {
        let body = syntax::parse(input).map_err(ImportError::new)?;
        let declarations: Vec<_> = body.rows.iter().map(Row::declaration).collect();
        // Reference errors suppress warnings. Keep reachability findings private
        // until semantic checks succeed and shadowing proofs are available.
        let mut findings = lint::diagnose(&declarations, &[]);
        if findings.iter().any(|f| f.severity == Severity::Error) {
            return Err(ImportError {
                kind: ErrorKind::InvalidReferences,
                diagnostics: findings.into_iter().map(Diagnostic).collect(),
            });
        }

        let mut ids = BTreeMap::new();
        let mut names = Vec::with_capacity(body.rows.len());
        let mut defaults = Vec::new();
        for (index, row) in body.rows.iter().enumerate() {
            let name = match row.item {
                Item::Candidate { id, .. } | Item::Group { id, .. } => {
                    if ids.insert(id, index).is_some() {
                        return Err(ImportError::new(InvalidGraph));
                    }
                    id
                }
                Item::Rule { id, .. } => id,
                Item::Default { group } => {
                    defaults.push(group);
                    group
                }
            };
            // Each ID borrows a token from the exact source retained by the plan.
            names.push(
                input
                    .substr_range(name)
                    .ok_or_else(|| ImportError::new(InvalidGraph))?,
            );
        }
        let [group] = defaults.as_slice() else {
            return Err(ImportError::new(InvalidGraph));
        };
        let default = ids[group];
        let topology = resolve(&body, &ids).map_err(ImportError::new)?;
        let mut buffers = EvaluationBuffers::default();
        evaluate(&body, &topology, body.now, None, &mut buffers).map_err(ImportError::new)?;
        let choices = buffers.choices;
        drop((topology, buffers.inputs));
        if !choices[default].as_ref().is_some_and(Choice::available) {
            return Err(ImportError::new(InvalidGraph));
        }

        let coverage = proofs(&body.rows, Predicate::covers);
        lint::warn_shadowed(&declarations, &coverage, &mut findings);
        drop((declarations, coverage));
        let warnings = findings.into_iter().map(Diagnostic).collect();

        // Move the predicates used in the proof directly into the evaluator.
        let mut rules = Vec::new();
        for (index, row) in body.rows.into_iter().enumerate() {
            if let Item::Rule {
                predicate, group, ..
            } = row.item
            {
                rules.push(Rule {
                    row: index,
                    predicate,
                    group: ids[group],
                });
            }
        }
        // Release the index before copying up to 1 MiB of retained input.
        drop(ids);
        Ok((
            Self {
                source: input.into(),
                names,
                choices,
                rules,
                default,
            },
            warnings,
        ))
    }

    fn name(&self, row: usize) -> &str {
        &self.source[self.names[row]]
    }

    pub(super) fn explain(&self, target: &Target) -> Outcome<'_> {
        self.explain_with(self.first_match(target), &self.choices)
    }

    fn first_match(&self, target: &Target) -> Option<&Rule> {
        self.rules.iter().find(|r| r.predicate.matches(target))
    }

    fn explain_with(&self, matched: Option<&Rule>, choices: &[Option<Choice>]) -> Outcome<'_> {
        let group = matched.map_or(self.default, |r| r.group);
        let choice = choices[group].as_ref().expect("validated group");
        Outcome {
            rule: matched.map(|r| self.name(r.row)),
            group: self.name(group),
            candidate: choice.candidate.map(|i| self.name(i)),
            action: choice.action,
            reason: choice.reason,
        }
    }
}

/// Reparse the retained v2 bytes once per side. Indices refer to the exact
/// body used for the imported rule predicates, names and default.
pub(super) struct ScenarioPlan<'a> {
    plan: &'a Plan,
    body: Body<'a>,
    ids: BTreeMap<&'a str, usize>,
    topology: Topology,
}

impl<'a> ScenarioPlan<'a> {
    pub(super) fn prepare(plan: &'a Plan) -> Result<Self, ErrorKind> {
        let body = syntax::parse(&plan.source)?;
        let ids = body
            .rows
            .iter()
            .enumerate()
            .filter_map(|(index, row)| match row.item {
                Item::Candidate { id, .. } | Item::Group { id, .. } => Some((id, index)),
                _ => None,
            })
            .collect();
        let topology = resolve(&body, &ids)?;
        Ok(Self {
            plan,
            body,
            ids,
            topology,
        })
    }

    pub(super) fn is_route(&self, id: &str) -> bool {
        self.ids.get(id).is_some_and(|&i| {
            matches!(
                self.body.rows[i].item,
                Item::Candidate {
                    value: Candidate::Route(_),
                    ..
                }
            )
        })
    }

    pub(super) fn first_match(&self, target: &Target) -> Option<&Rule> {
        self.plan.first_match(target)
    }

    pub(super) fn explain(
        &self,
        matched: Option<&Rule>,
        now: u64,
        samples: &super::scenario::Samples<'_>,
        buffers: &mut EvaluationBuffers<'a>,
    ) -> Result<Option<Outcome<'_>>, ErrorKind> {
        evaluate(
            &self.body,
            &self.topology,
            now,
            Some((self.plan, samples)),
            buffers,
        )?;
        let choices = &buffers.choices;
        let fallback = choices[self.plan.default].as_ref().ok_or(InvalidGraph)?;
        Ok(fallback
            .available()
            .then(|| self.plan.explain_with(matched, choices)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::import::syntax::parse;
    use std::fmt::Write;

    #[test]
    fn coverage_cost_and_earliest_witness_are_bounded() {
        for identical in [false, true] {
            let mut input =
                String::from("wayvex 2 0 0\ncandidate c reject\ngroup g first c\ndefault g\n");
            for i in 0..512 {
                let name = if identical { 0 } else { i };
                writeln!(input, "rule r{i} host h{name}.example g").unwrap();
            }
            let body = parse(&input).unwrap();
            let mut comparisons = 0;
            let pairs = proofs(&body.rows, |a, b| {
                comparisons += 1;
                a.covers(b)
            });
            if identical {
                assert_eq!(comparisons, 511);
                assert_eq!(pairs.len(), 511);
                assert!(
                    pairs
                        .iter()
                        .enumerate()
                        .all(|(i, p)| p.earlier == 3 && p.later == i + 4)
                );
            } else {
                assert_eq!(comparisons, 130_816);
                assert!(pairs.is_empty());
            }
            let (_, warnings) = Plan::compile(&input).unwrap();
            assert_eq!(warnings.len(), pairs.len());
        }
    }

    #[test]
    fn choices_retain_local_evidence_even_for_unavailable_children() {
        let (plan, _) = Plan::compile(
            "wayvex 2 5 1
candidate a route 1 down 0
candidate b route 4 up
candidate c reject
group x explicit a c a
group y latency a b
group z first y x
group safe first z c b
group preferred first c z b
group pinned explicit a a b
rule failed host test.example z
default safe",
        )
        .unwrap();
        let choice = |i: usize| plan.choices[i].as_ref().unwrap();
        assert_eq!(choice(0).reason, "stale");
        assert_eq!(choice(0).latency, Some(0));
        assert_eq!(choice(3).examined, 1..2);
        assert_eq!(choice(3).candidate, Some(0));
        assert_eq!(choice(4).examined, 0..2);
        assert_eq!(choice(5).examined, 0..2);
        assert_eq!(choice(6).examined, 0..2);
        assert_eq!(choice(7).examined, 0..1);
        // Reusing a member ID across groups must not create a second match.
        assert_eq!(choice(8).examined, 0..1);
        assert_eq!(choice(8).reason, "stale");
        let result = plan.explain(&Target::parse("host", "test.example").unwrap());
        assert_eq!(result.action(), Action::Unavailable);
        assert_eq!(result.candidate(), None);
        assert_eq!(result.reason(), "no-eligible-latency");
    }
}
