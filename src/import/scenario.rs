//! Private bridge from immutable imports to their native offline evaluators.

use super::{Evaluation, Imported, Validated, View, plan::ScenarioPlan, syntax};
use crate::Snapshot;
use crate::config::{Candidate, Graph, Health, Sample};
use crate::generation::{CompareError, Observation, Scenario, Summary};
use crate::policy::{CaptureError, Policy};
use std::collections::BTreeMap;

pub(super) type Samples<'a> = BTreeMap<&'a str, &'a Observation<'a>>;

enum Engine<'a> {
    V1 {
        graph: &'a Graph,
        policy: Policy<'a>,
    },
    V2(ScenarioPlan<'a>),
}

pub(crate) struct Prepared<'a>(Engine<'a>);

impl Imported {
    pub(crate) fn source_len(&self) -> usize {
        self.source.len()
    }

    pub(crate) fn prepare(&self) -> Result<Prepared<'_>, CompareError> {
        use CompareError::InvalidPlan;
        let engine = match &self.data {
            Validated::V1(document) => {
                let graph = &document.config.graph;
                let policy = Policy::compile(graph).map_err(|_| InvalidPlan)?;
                Engine::V1 { graph, policy }
            }
            Validated::V2(plan) => {
                let source = std::str::from_utf8(&self.source).map_err(|_| InvalidPlan)?;
                let body = syntax::parse(source).map_err(|_| InvalidPlan)?;
                Engine::V2(ScenarioPlan::prepare(plan, body).map_err(|_| InvalidPlan)?)
            }
        };
        Ok(Prepared(engine))
    }
}

impl Prepared<'_> {
    pub(crate) fn is_route(&self, id: &str) -> bool {
        match &self.0 {
            Engine::V1 { graph, .. } => matches!(graph.candidates.get(id), Some(Candidate::Route)),
            Engine::V2(plan) => plan.is_route(id),
        }
    }

    pub(crate) fn explain(
        &self,
        case: &Scenario<'_>,
        samples: &Samples<'_>,
        index: usize,
    ) -> Result<Summary, CompareError> {
        use CompareError::{InvalidPlan, UnusableDefault};
        match &self.0 {
            Engine::V1 { policy, .. } => {
                // A fresh runtime gives every case its own independent timeline.
                let health = Health {
                    revision: 1,
                    samples: samples
                        .iter()
                        .map(|(&id, s)| (id.to_owned(), Sample { at: s.at, up: s.up }))
                        .collect(),
                };
                let snapshot = policy
                    .runtime()
                    .capture_checked(health, || case.now)
                    .map_err(|error| match error {
                        CaptureError::Invalid(_) => InvalidPlan,
                        CaptureError::UnusableDefault(_) => UnusableDefault(index),
                    })?;
                let view = View(Evaluation::V1(Snapshot(snapshot)));
                Ok(Summary::from_outcome(view.explain(case.target)))
            }
            Engine::V2(plan) => {
                let result = plan
                    .explain(case.target, case.now, samples)
                    .map_err(|_| InvalidPlan)?
                    .ok_or(UnusableDefault(index))?;
                Ok(Summary::from_outcome(result))
            }
        }
    }
}
