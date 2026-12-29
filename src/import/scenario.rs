//! Private bridge from immutable imports to their native offline evaluators.

use super::{
    EvaluationBuffers, Imported, Outcome, Validated,
    plan::{Rule, ScenarioPlan},
};
use crate::config::{Candidate, Graph, Health, Sample};
use crate::generation::{CompareError, Observation, Summary};
use crate::policy::{CaptureError, Policy};
use crate::{Decision, Target, config};
use std::cell::OnceCell;
use std::collections::BTreeMap;

pub(super) type Samples<'a> = BTreeMap<&'a str, &'a Observation<'a>>;

// One complete input per case. Both v1 runtimes can borrow the same
// revision, while v2-only cases never allocate a second map.
pub(crate) struct CaseSamples<'a> {
    observations: Samples<'a>,
    v1: OnceCell<Health<&'a str>>,
}

impl<'a> CaseSamples<'a> {
    pub(crate) fn new(observations: Samples<'a>) -> Self {
        Self {
            observations,
            v1: OnceCell::new(),
        }
    }

    fn health(&self) -> &Health<&'a str> {
        self.v1.get_or_init(|| Health {
            revision: 1,
            samples: self
                .observations
                .iter()
                .map(|(&id, s)| (id, Sample { at: s.at, up: s.up }))
                .collect(),
        })
    }
}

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
        self.source_bytes().len()
    }

    pub(crate) fn prepare(&self) -> Result<Prepared<'_>, CompareError> {
        use CompareError::InvalidPlan;
        let engine = match &self.data {
            Validated::V1(document, _) => {
                let graph = &document.config.graph;
                let policy = Policy::compile(graph).map_err(|_| InvalidPlan)?;
                Engine::V1 { graph, policy }
            }
            Validated::V2(plan) => {
                Engine::V2(ScenarioPlan::prepare(plan).map_err(|_| InvalidPlan)?)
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

    pub(crate) fn for_target(&self, target: &Target) -> Query<'_> {
        Query(match &self.0 {
            Engine::V1 { graph, policy } => Selection::V1(policy, graph.first_match(&target.0)),
            Engine::V2(plan) => Selection::V2(plan, plan.first_match(target)),
        })
    }
}

// Only the ordered match is independent of time and observations.
enum Selection<'a> {
    V1(&'a Policy<'a>, Option<&'a config::Rule>),
    V2(&'a ScenarioPlan<'a>, Option<&'a Rule>),
}

pub(crate) struct Query<'a>(Selection<'a>);

impl<'a> Query<'a> {
    pub(crate) fn explain(
        &self,
        now: u64,
        samples: &CaseSamples<'_>,
        index: usize,
        buffers: &mut EvaluationBuffers<'a>,
    ) -> Result<Summary, CompareError> {
        use CompareError::{InvalidPlan, UnusableDefault};
        match self.0 {
            Selection::V1(policy, matched) => {
                // A fresh runtime gives every case its own independent timeline.
                let snapshot = policy
                    .runtime()
                    .capture_checked(samples.health(), || now)
                    .map_err(|error| match error {
                        CaptureError::Invalid(_) => InvalidPlan,
                        CaptureError::UnusableDefault(_) => UnusableDefault(index),
                    })?;
                let decision = Decision(snapshot.explain_match(matched));
                Ok(Summary::from_outcome(Outcome::v1(decision)))
            }
            Selection::V2(plan, matched) => {
                let result = plan
                    .explain(matched, now, &samples.observations, buffers)
                    .map_err(|_| InvalidPlan)?
                    .ok_or(UnusableDefault(index))?;
                Ok(Summary::from_outcome(result))
            }
        }
    }
}

#[test]
fn only_v1_materializes_health_and_borrows_it_again_in_the_same_case() {
    let target = Target::parse("host", "test.example").unwrap();
    let sample = Observation {
        route: "r",
        at: 1,
        up: true,
        latency_ms: None,
    };
    let samples = CaseSamples::new(BTreeMap::from([("r", &sample)]));
    let v2 = Imported::parse(b"wayvex 2 1 0\ncandidate r route 1 up\ngroup g first r\ndefault g")
        .unwrap();
    let mut buffers = EvaluationBuffers::default();
    let prepared = v2.prepare().unwrap();
    prepared
        .for_target(&target)
        .explain(1, &samples, 0, &mut buffers)
        .unwrap();
    assert!(samples.v1.get().is_none());

    let v1 =
        Imported::parse(b"wayvex 1 1 0\ncandidate r route 1 up\ngroup g r\ndefault g").unwrap();
    let plan = v1.prepare().unwrap();
    let query = plan.for_target(&target);
    query.explain(1, &samples, 0, &mut buffers).unwrap();
    let first = samples.v1.get().unwrap();
    assert_eq!(first.revision, 1);
    let (&route, _) = first.samples.first_key_value().unwrap();
    assert!(std::ptr::eq(route, sample.route));
    query.explain(1, &samples, 0, &mut buffers).unwrap();
    assert!(std::ptr::eq(first, samples.health()));
}
