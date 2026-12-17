use crate::config::{Candidate, Config, Target};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy)]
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
    examined: &'a [String],
    candidate: &'a str,
    action: Action,
    reason: &'static str,
}

impl Choice<'_> {
    fn available(&self) -> bool {
        !matches!(self.action, Action::Unavailable)
    }
}

pub enum Visit {
    Group,
    Candidate {
        selected: bool,
        reason: &'static str,
    },
}

pub struct Policy<'a> {
    config: &'a Config,
    choices: BTreeMap<&'a str, Choice<'a>>,
}

pub struct Decision<'a> {
    pub rule: Option<&'a str>,
    pub group: &'a str,
    pub candidate: &'a str,
    pub action: Action,
    pub reason: &'static str,
}

impl<'a> Policy<'a> {
    pub fn compile(config: &'a Config) -> Result<Self, String> {
        let mut choices = BTreeMap::new();
        for (id, candidate) in &config.candidates {
            let (action, reason) = match candidate {
                Candidate::Direct => (Action::Direct, "explicit-direct"),
                Candidate::Reject => (Action::Reject, "explicit-reject"),
                Candidate::Route(None) => (Action::Unavailable, "missing"),
                Candidate::Route(Some(s)) if config.now - s.at > config.max_age => {
                    (Action::Unavailable, "stale")
                }
                Candidate::Route(Some(s)) if !s.up => (Action::Unavailable, "down"),
                Candidate::Route(Some(_)) => (Action::Route, "fresh-up"),
            };
            choices.insert(
                id.as_str(),
                Choice {
                    examined: &[],
                    candidate: id,
                    action,
                    reason,
                },
            );
        }

        // Postorder traversal avoids recursion and evaluates shared subgroups once.
        let mut active = BTreeSet::new();
        for root in config.groups.keys() {
            let mut stack = vec![(root.as_str(), false)];
            while let Some((id, visited)) = stack.pop() {
                if choices.contains_key(id) {
                    continue;
                }
                let members = config
                    .groups
                    .get(id)
                    .ok_or_else(|| format!("unknown member {id}"))?;
                if !visited {
                    if !active.insert(id) {
                        return Err(format!("group cycle at {id}"));
                    }
                    stack.push((id, true));
                    stack.extend(members.iter().rev().map(|m| (m.as_str(), false)));
                    continue;
                }
                active.remove(id);
                // If none qualify, explain the first failed leaf in declaration order.
                let winner = members.iter().position(|m| choices[m.as_str()].available());
                let (index, examined) = match winner {
                    Some(i) => (i, &members[..=i]),
                    None => (0, members.as_slice()),
                };
                let choice = Choice {
                    examined,
                    ..choices[members[index].as_str()]
                };
                choices.insert(id, choice);
            }
        }
        let fallback = choices[config.default.as_str()];
        if !fallback.available() {
            return Err(format!(
                "unusable default {}: {} is {}",
                config.default, fallback.candidate, fallback.reason
            ));
        }
        Ok(Self { config, choices })
    }

    pub fn explain(&self, target: &Target) -> Decision<'a> {
        let matched = self.config.rules.iter().find(|r| &r.target == target);
        let group = matched.map_or(self.config.default.as_str(), |r| r.group.as_str());
        let choice = self.choices[group];
        Decision {
            rule: matched.map(|r| r.id.as_str()),
            group,
            candidate: choice.candidate,
            action: choice.action,
            reason: choice.reason,
        }
    }

    /// Depth-first visits to the recorded prefixes, with one cursor per
    /// active group. A caller can stop without expanding a shared subgraph.
    pub fn trace(&self, decision: &Decision<'a>) -> impl Iterator<Item = (usize, &'a str, Visit)> {
        let mut root = Some(decision.group);
        let mut stack: Vec<std::slice::Iter<'a, String>> = Vec::new();
        std::iter::from_fn(move || {
            let id = loop {
                let Some(members) = stack.last_mut() else {
                    break root.take()?;
                };
                if let Some(member) = members.next() {
                    break member.as_str();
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
mod tests {
    use super::*;
    use crate::config;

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
            let result = config::parse(&input).and_then(|c| Policy::compile(&c).map(|_| ()));
            assert!(result.unwrap_err().contains(error), "{body}");
        }
        assert!(config::parse("wayvex 2 10 5\ncandidate c direct\ngroup g c\ndefault g").is_err());
    }
}
