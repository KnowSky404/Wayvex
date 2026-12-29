use crate::config::{Candidate, Graph, Health, Rule, Target};
use std::borrow::Borrow;
use std::collections::{BTreeMap, btree_map::Entry};
use std::sync::Arc;

/// Descriptive outcome of an offline decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Direct,
    Reject,
    Route,
    Unavailable,
}

#[derive(Clone, Copy)]
struct Choice<'a> {
    // Empty for a leaf. Groups borrow the prefix through the winner, or
    // all members when unavailable, so tracing never repeats selection.
    examined: &'a [Arc<str>],
    candidate: &'a str,
    action: Action,
    reason: &'static str,
}

impl Choice<'_> {
    fn available(&self) -> bool {
        !matches!(self.action, Action::Unavailable)
    }
}

/// One group or candidate visited in the recorded selection order.
#[derive(Debug, Eq, PartialEq)]
pub enum Visit {
    Group,
    Candidate {
        selected: bool,
        reason: &'static str,
    },
}

pub struct Policy<'a> {
    graph: &'a Graph,
    order: Vec<&'a str>,
}

pub(crate) enum CaptureError {
    Invalid(&'static str),
    UnusableDefault(String),
}

// The temporary compiler can be dropped while a view still borrows its graph.
// A document lends its samples. A stream of revisions can still transfer ownership.
pub struct Runtime<'p, 'a, H> {
    policy: &'p Policy<'a>,
    last: Option<(u64, H)>,
}

pub struct Snapshot<'a> {
    graph: &'a Graph,
    choices: BTreeMap<&'a str, Choice<'a>>,
}

pub struct Decision<'a> {
    choices: &'a BTreeMap<&'a str, Choice<'a>>,
    pub rule: Option<&'a str>,
    pub group: &'a str,
    pub candidate: &'a str,
    pub action: Action,
    pub reason: &'static str,
}

impl Graph {
    pub(crate) fn first_match(&self, target: &Target) -> Option<&Rule> {
        self.rules.iter().find(|r| &r.target == target)
    }
}

impl<'a> Policy<'a> {
    pub fn compile(graph: &'a Graph) -> Result<Self, String> {
        for group in std::iter::once(&graph.default).chain(graph.rules.iter().map(|r| &r.group)) {
            if !graph.groups.contains_key(group) {
                return Err(format!("unknown group {group}"));
            }
        }

        // Keep one cursor per active group, even for very wide member lists.
        // Finish each group once, after all its children, in v1 diagnostic order.
        enum State {
            Active,
            Done,
        }
        let mut order = Vec::with_capacity(graph.groups.len());
        let mut states = BTreeMap::new();
        let mut roots = graph.groups.keys();
        let mut stack: Vec<(&str, std::slice::Iter<'_, Arc<str>>)> = Vec::new();
        loop {
            let id = if let Some((id, members)) = stack.last_mut() {
                let Some(member) = members.next() else {
                    states.insert(*id, State::Done);
                    order.push(*id);
                    stack.pop();
                    continue;
                };
                member.as_ref()
            } else {
                let Some(root) = roots.next() else { break };
                root.as_str()
            };
            if graph.candidates.contains_key(id) {
                continue;
            }
            match states.entry(id) {
                Entry::Occupied(state) => match state.get() {
                    State::Done => continue,
                    State::Active => return Err(format!("group cycle at {id}")),
                },
                Entry::Vacant(state) => state.insert(State::Active),
            };
            let members = graph
                .groups
                .get(id)
                .ok_or_else(|| format!("unknown member {id}"))?;
            if members.is_empty() {
                return Err(format!("empty group {id}"));
            }
            stack.push((id, members.iter()));
        }
        Ok(Self { graph, order })
    }

    pub fn runtime<H>(&self) -> Runtime<'_, 'a, H> {
        Runtime {
            policy: self,
            last: None,
        }
    }
}

impl<'a, H> Runtime<'_, 'a, H> {
    /// Take one clock reading in the sample time domain. Only the latest
    /// accepted input is retained, never an earlier decision or winner.
    pub fn capture(&mut self, input: H, clock: impl FnOnce() -> u64) -> Result<Snapshot<'a>, String>
    where
        H: Borrow<Health>,
    {
        self.capture_checked(input, clock).map_err(|e| match e {
            CaptureError::Invalid(message) => message.into(),
            CaptureError::UnusableDefault(message) => message,
        })
    }

    // Preserve the v1 messages while letting offline comparison classify
    // default loss without inspecting a formatted error.
    pub(crate) fn capture_checked<K: Ord + Borrow<str>>(
        &mut self,
        input: H,
        clock: impl FnOnce() -> u64,
    ) -> Result<Snapshot<'a>, CaptureError>
    where
        H: Borrow<Health<K>>,
    {
        let now = clock();
        let health = input.borrow();
        if health.revision == 0 {
            return Err(CaptureError::Invalid("invalid health revision"));
        }
        if let Some((last_time, last)) = &self.last {
            let last = last.borrow();
            if now < *last_time {
                return Err(CaptureError::Invalid("evaluation time moved backwards"));
            }
            if health.revision < last.revision
                || (health.revision == last.revision && health != last)
            {
                return Err(CaptureError::Invalid("invalid health revision"));
            }
        }
        for (id, sample) in &health.samples {
            if !matches!(
                self.policy.graph.candidates.get(id.borrow()),
                Some(Candidate::Route)
            ) {
                return Err(CaptureError::Invalid("invalid health candidate"));
            }
            if sample.at > now {
                return Err(CaptureError::Invalid("future sample"));
            }
        }
        // A valid update remains authoritative even if its default is down.
        let (_, health) = self.last.insert((now, input));
        Snapshot::evaluate(self.policy, (*health).borrow(), now)
            .map_err(CaptureError::UnusableDefault)
    }
}

impl<'a> Snapshot<'a> {
    fn evaluate<K: Ord + Borrow<str>>(
        policy: &Policy<'a>,
        health: &Health<K>,
        now: u64,
    ) -> Result<Self, String> {
        let graph = policy.graph;
        let mut choices = BTreeMap::new();
        for (id, candidate) in &graph.candidates {
            let (action, reason) = match candidate {
                Candidate::Direct => (Action::Direct, "explicit-direct"),
                Candidate::Reject => (Action::Reject, "explicit-reject"),
                Candidate::Route => match health.samples.get(id.as_ref()) {
                    None => (Action::Unavailable, "missing"),
                    Some(s) if now - s.at > graph.max_age => (Action::Unavailable, "stale"),
                    Some(s) if !s.up => (Action::Unavailable, "down"),
                    Some(_) => (Action::Route, "fresh-up"),
                },
            };
            choices.insert(
                id.as_ref(),
                Choice {
                    examined: &[],
                    candidate: id,
                    action,
                    reason,
                },
            );
        }
        for &id in &policy.order {
            let members = &graph.groups[id];
            let winner = members
                .iter()
                .map(|m| &choices[m.as_ref()])
                .enumerate()
                .find(|(_, choice)| choice.available());
            // If none qualify, explain the first failed leaf in declaration order.
            let (selected, examined) = match winner {
                Some((i, choice)) => (choice, &members[..=i]),
                None => (&choices[members[0].as_ref()], members.as_ref()),
            };
            let choice = Choice {
                examined,
                ..*selected
            };
            choices.insert(id, choice);
        }
        let fallback = choices[graph.default.as_str()];
        if !fallback.available() {
            return Err(format!(
                "unusable default {}: {} is {}",
                graph.default, fallback.candidate, fallback.reason
            ));
        }
        Ok(Self { graph, choices })
    }

    pub fn rule_count(&self) -> usize {
        self.graph.rules.len()
    }

    pub fn group_count(&self) -> usize {
        self.graph.groups.len()
    }

    pub fn explain(&self, target: &Target) -> Decision<'_> {
        self.explain_match(self.graph.first_match(target))
    }

    pub(crate) fn explain_match<'s>(&'s self, matched: Option<&'s Rule>) -> Decision<'s> {
        let group = matched.map_or(self.graph.default.as_str(), |r| r.group.as_str());
        let choice = self.choices[group];
        Decision {
            choices: &self.choices,
            rule: matched.map(|r| r.id.as_str()),
            group,
            candidate: choice.candidate,
            action: choice.action,
            reason: choice.reason,
        }
    }
}

impl<'a> Decision<'a> {
    /// Depth-first visits to the recorded prefixes, with one cursor per
    /// active group. A caller can stop without expanding a shared subgraph.
    pub fn trace(&self) -> impl Iterator<Item = (usize, &'a str, Visit)> {
        let mut root = Some(self.group);
        let mut stack: Vec<std::slice::Iter<'a, Arc<str>>> = Vec::new();
        std::iter::from_fn(move || {
            let id = loop {
                let Some(members) = stack.last_mut() else {
                    break root.take()?;
                };
                if let Some(member) = members.next() {
                    break member.as_ref();
                }
                stack.pop();
            };
            let depth = stack.len();
            let choice = self.choices[id];
            let visit = if choice.examined.is_empty() {
                Visit::Candidate {
                    selected: choice.available(),
                    reason: choice.reason,
                }
            } else {
                stack.push(choice.examined.iter());
                Visit::Group
            };
            Some((depth, id, visit))
        })
    }
}

#[cfg(test)]
mod differential;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{self, Sample};

    #[test]
    fn groups_share_names_without_collapsing_visits() {
        let input =
            "wayvex 1 0 0\ngroup early a a\ncandidate a direct\ngroup g a a\ngroup h a\ndefault g";
        let graph = config::parse(input).unwrap().graph;
        let (name, _) = graph.candidates.get_key_value("a").unwrap();
        let early = &graph.groups["early"];
        assert_eq!(early.len(), 2);
        assert!(Arc::ptr_eq(&early[0], &early[1]));
        assert_eq!(graph.groups["g"].len(), 2);
        assert!(Arc::ptr_eq(&graph.groups["g"][0], name));
        assert!(Arc::ptr_eq(&graph.groups["h"][0], name));
    }

    #[test]
    fn rejects_invalid_configurations() {
        for (body, error) in [
            ("candidate c direct\ngroup c c", "duplicate ID c"),
            ("group g g\ndefault g", "group cycle"),
            ("group g x\ndefault g", "unknown member x"),
            ("default x", "unknown group x"),
            ("group g", "empty group"),
            ("candidate c reject", "missing default"),
            ("default g\ndefault g", "duplicate default"),
            ("candidate c route 11 up", "future sample"),
            (
                "candidate c route 0 up\ngroup g c\ndefault g",
                "unusable default",
            ),
            (
                "candidate c route\ngroup g c\ndefault g",
                "unusable default",
            ),
            (
                "candidate c reject\ngroup g c\ndefault g\nrule r host x bad",
                "unknown group bad",
            ),
        ] {
            let input = format!("wayvex 1 10 5\n{body}");
            let result = config::parse(&input).and_then(|c| {
                let policy = Policy::compile(&c.graph)?;
                policy.runtime().capture(c.health, || c.now).map(|_| ())
            });
            assert!(result.unwrap_err().contains(error), "{body}");
        }
        assert!(config::parse("wayvex 2 10 5\ncandidate c direct\ngroup g c\ndefault g").is_err());
    }

    const POLICY: &str = "wayvex 1 100 10
candidate west route 90 up
candidate east route 90 up
candidate local direct
group pool west east
group preferred pool
group bypass local
rule first host x preferred
rule retry host x bypass
default bypass";

    #[test]
    fn one_clock_read_per_capture_and_stable_evidence_across_aging() {
        let config = config::parse(POLICY).unwrap();
        let policy = Policy::compile(&config.graph).unwrap();
        let mut runtime = policy.runtime();
        let target = Target::Host("x".into());
        let mut reads = 0;
        let mut tick = || {
            reads += 1;
            99 + reads
        };
        let fresh = runtime.capture(config.health.clone(), &mut tick).unwrap();
        let first = fresh.explain(&target);
        let stale = runtime.capture(config.health, &mut tick).unwrap();
        let second = stale.explain(&target);
        assert!(matches!(second.action, Action::Unavailable));
        assert_eq!((second.candidate, second.reason), ("west", "stale"));
        assert_eq!(second.trace().count(), 4);

        // Consume the earlier decision's lazy evidence after the next capture.
        assert!(matches!(first.action, Action::Route));
        assert_eq!(first.candidate, "west");
        let mut visits = first.trace();
        assert!(matches!(
            visits.nth(2),
            Some((
                2,
                "west",
                Visit::Candidate {
                    selected: true,
                    reason: "fresh-up"
                }
            ))
        ));
        assert!(visits.next().is_none());
        assert_eq!(reads, 2);
    }

    #[test]
    fn full_revisions_change_winners_without_retry_or_implicit_direct() {
        let config = config::parse(POLICY).unwrap();
        let policy = Policy::compile(&config.graph).unwrap();
        let mut runtime = policy.runtime();
        let target = Target::Host("x".into());
        let mut health = config.health;
        health.samples.get_mut("west").unwrap().up = false;
        let down = runtime.capture(health.clone(), || 100).unwrap();
        assert_eq!(down.explain(&target).candidate, "east");

        health.revision += 1;
        health.samples.clear();
        let missing = runtime.capture(health.clone(), || 100).unwrap();
        let failed = missing.explain(&target);
        assert_eq!(failed.rule, Some("first"));
        assert_eq!((failed.candidate, failed.reason), ("west", "missing"));
        assert!(matches!(failed.action, Action::Unavailable));

        health.revision += 1;
        health
            .samples
            .insert("west".into(), Sample { at: 101, up: true });
        let recovered = runtime.capture(health, || 101).unwrap();
        let winner = recovered.explain(&target);
        assert_eq!(winner.candidate, "west");
        assert!(matches!(winner.action, Action::Route));
        assert!(matches!(
            down.explain(&target).trace().nth(2),
            Some((
                2,
                "west",
                Visit::Candidate {
                    selected: false,
                    reason: "down"
                }
            ))
        ));
    }

    #[test]
    fn malformed_updates_do_not_replace_the_last_accepted_input() {
        let config = config::parse(POLICY).unwrap();
        let policy = Policy::compile(&config.graph).unwrap();
        let mut runtime = policy.runtime();
        let mut health = config.health;
        health.revision = 2;
        runtime.capture(health.clone(), || 100).unwrap();

        for id in ["unknown!", "pool", "local"] {
            let mut invalid = health.clone();
            invalid.revision = 3;
            invalid
                .samples
                .insert(id.into(), Sample { at: 100, up: true });
            assert_eq!(
                runtime.capture(invalid, || 101).err().unwrap(),
                "invalid health candidate"
            );
        }
        let mut future = health.clone();
        future.revision = 3;
        future.samples.get_mut("east").unwrap().at = u64::MAX;
        assert_eq!(
            runtime.capture(future, || 101).err().unwrap(),
            "future sample"
        );
        assert!(runtime.capture(health.clone(), || 99).is_err());
        for revision in [0, 1, 2] {
            let mut invalid = health.clone();
            invalid.revision = revision;
            invalid.samples.clear();
            assert_eq!(
                runtime.capture(invalid, || 100).err().unwrap(),
                "invalid health revision"
            );
        }
        assert!(runtime.capture(health, || 100).is_ok());
    }

    #[test]
    fn losing_the_default_prevents_reuse_even_with_a_matching_healthy_rule() {
        let config = config::parse(
            "wayvex 1 0 0
candidate ok direct
candidate safe route 0 up
group local ok
group fallback safe
rule first host x local
default fallback",
        )
        .unwrap();
        let policy = Policy::compile(&config.graph).unwrap();
        let mut runtime = policy.runtime();
        let old = config.health;
        runtime.capture(old.clone(), || 0).unwrap();
        let mut lost = old.clone();
        lost.revision = 2;
        lost.samples.get_mut("safe").unwrap().up = false;
        assert_eq!(
            runtime.capture(lost, || 0).err().unwrap(),
            "unusable default fallback: safe is down"
        );
        assert!(runtime.capture(old.clone(), || 0).is_err());

        let mut restored = old;
        restored.revision = 3;
        runtime.capture(restored.clone(), || 0).unwrap();
        assert_eq!(
            runtime.capture(restored, || u64::MAX).err().unwrap(),
            "unusable default fallback: safe is stale"
        );
    }
}
