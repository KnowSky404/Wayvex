//! Offline selection over members in declaration order.

use std::ops::Range;

pub(crate) struct Member<'a> {
    pub(crate) id: &'a str,
    pub(crate) available: bool,
    pub(crate) latency_ms: Option<u64>,
}

pub(crate) enum Strategy<'a> {
    Explicit(&'a str),
    MinLatency,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum SelectionError {
    EmptyGroup,
    UnknownMember,
    AmbiguousMember,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Selection {
    pub(crate) winner: Option<usize>,
    /// Both strategies examine a contiguous run of declaration indices.
    pub(crate) examined: Range<usize>,
}

pub(crate) fn choose(
    strategy: Strategy<'_>,
    members: &[Member<'_>],
) -> Result<Selection, SelectionError> {
    if members.is_empty() {
        return Err(SelectionError::EmptyGroup);
    }

    match strategy {
        Strategy::Explicit(id) => {
            // Resolve the ID before considering availability. Only the chosen
            // member contributes evidence, even when it is unavailable.
            let mut matches = members.iter().enumerate().filter(|(_, m)| m.id == id);
            let (index, member) = matches.next().ok_or(SelectionError::UnknownMember)?;
            if matches.next().is_some() {
                return Err(SelectionError::AmbiguousMember);
            }
            Ok(Selection {
                winner: member.available.then_some(index),
                examined: index..index + 1,
            })
        }
        Strategy::MinLatency => {
            // min_by_key retains the first minimum in declaration order.
            let winner = members
                .iter()
                .enumerate()
                .filter(|(_, m)| m.available)
                .filter_map(|(index, m)| m.latency_ms.map(|ms| (index, ms)))
                .min_by_key(|&(_, ms)| ms)
                .map(|(index, _)| index);
            Ok(Selection {
                winner,
                examined: 0..members.len(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Strategy::{Explicit, MinLatency};
    use super::*;

    fn member(id: &str, available: bool, latency_ms: Option<u64>) -> Member<'_> {
        Member {
            id,
            available,
            latency_ms,
        }
    }

    #[test]
    fn empty_groups_are_invalid_for_both_strategies() {
        for strategy in [Explicit("a"), MinLatency] {
            assert_eq!(choose(strategy, &[]), Err(SelectionError::EmptyGroup));
        }
    }

    #[test]
    fn explicit_requires_one_exact_match_regardless_of_availability() {
        let members = [
            member("a", false, None),
            member("b", true, Some(0)),
            member("a", true, Some(1)),
        ];
        assert_eq!(
            choose(Explicit("A"), &members),
            Err(SelectionError::UnknownMember)
        );
        assert_eq!(
            choose(Explicit("a"), &members),
            Err(SelectionError::AmbiguousMember)
        );
    }

    #[test]
    fn explicit_ignores_latency_and_never_falls_through() {
        for available in [true, false] {
            let members = [
                member("a", true, Some(0)),
                member("b", available, None),
                member("c", true, Some(1)),
            ];
            let selection = choose(Explicit("b"), &members).unwrap();
            assert_eq!(selection.winner, if available { Some(1) } else { None });
            assert_eq!(selection.examined, 1..2);
        }
    }

    #[test]
    fn minimum_accepts_zero_and_examines_later_ties_in_declaration_order() {
        let members = [
            member("slow", true, Some(8)),
            member("z", true, Some(0)),
            member("a", true, Some(0)),
            member("last", true, Some(3)),
        ];
        let selection = choose(MinLatency, &members).unwrap();
        assert_eq!(selection.winner, Some(1));
        assert_eq!(selection.examined, 0..4);
    }

    #[test]
    fn minimum_requires_availability_and_a_supplied_latency() {
        let members = [
            member("down", false, Some(0)),
            member("missing", true, None),
            member("measured", true, Some(u64::MAX)),
        ];
        let none = choose(MinLatency, &members[..2]).unwrap();
        assert_eq!(none.winner, None);
        assert_eq!(none.examined, 0..2);

        let selection = choose(MinLatency, &members).unwrap();
        assert_eq!(selection.winner, Some(2));
        assert_eq!(selection.examined, 0..3);
    }
}
