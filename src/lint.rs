//! Structural diagnostics over source declarations, before IDs are collapsed.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;

pub(crate) struct Declaration<'a> {
    pub(crate) line: NonZeroUsize,
    pub(crate) kind: Kind<'a>,
}

/// Members can name groups or candidates. Rule and default roots require groups.
#[derive(Clone, Copy)]
pub(crate) enum Kind<'a> {
    Candidate { id: &'a str },
    Group { id: &'a str, members: &'a [&'a str] },
    Rule { id: &'a str, group: &'a str },
    Default { group: &'a str },
}

/// Caller-proven complete coverage, indexed into the entire declaration slice.
pub(crate) struct Coverage {
    pub(crate) earlier: usize,
    pub(crate) later: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Finding {
    pub(crate) severity: Severity,
    pub(crate) code: &'static str,
    pub(crate) line: NonZeroUsize,
    pub(crate) field: &'static str,
    pub(crate) related_line: Option<NonZeroUsize>,
}

/// Advisory only. The importer must validate grammar, default and graph
/// even when there are no findings. Supply only proven coverage pairs
/// for this exact ordered declaration slice.
pub(crate) fn diagnose(declarations: &[Declaration<'_>], coverage: &[Coverage]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut ids = BTreeMap::new();
    let mut ambiguous = BTreeSet::new();

    // Index all kinds together before resolving forward references.
    for (index, declaration) in declarations.iter().enumerate() {
        let id = match declaration.kind {
            Kind::Candidate { id } | Kind::Group { id, .. } | Kind::Rule { id, .. } => id,
            Kind::Default { .. } => continue,
        };
        let first = *ids.entry(id).or_insert(index);
        if first != index {
            ambiguous.insert(id);
            findings.push(Finding {
                severity: Severity::Error,
                code: "duplicate_id",
                line: declaration.line,
                field: "id",
                related_line: Some(declarations[first].line),
            });
        }
    }

    let mut incoming = vec![0usize; declarations.len()];
    let mut reached = vec![false; declarations.len()];
    let mut defaults = 0;
    let mut empty_group = false;
    for declaration in declarations {
        let (references, root) = match &declaration.kind {
            Kind::Candidate { .. } => continue,
            Kind::Group { members, .. } => {
                empty_group |= members.is_empty();
                (*members, false)
            }
            Kind::Rule { group, .. } => (std::slice::from_ref(group), true),
            Kind::Default { group } => {
                defaults += 1;
                (std::slice::from_ref(group), true)
            }
        };
        for &id in references {
            // A duplicate already has an error. Its kind cannot be resolved reliably.
            if ambiguous.contains(id) {
                continue;
            }
            let target = ids.get(id).map(|&i| (i, declarations[i].kind));
            match (root, target) {
                (true, Some((i, Kind::Group { .. }))) => reached[i] = true,
                (false, Some((i, Kind::Group { .. } | Kind::Candidate { .. }))) => incoming[i] += 1,
                _ => findings.push(Finding {
                    severity: Severity::Error,
                    code: "invalid_reference",
                    line: declaration.line,
                    field: if root { "group" } else { "member" },
                    related_line: target.map(|(i, _)| declarations[i].line),
                }),
            }
        }
    }

    if findings.is_empty()
        && defaults == 1
        && !empty_group
        && propagate_reachability(declarations, &ids, &mut incoming, &mut reached)
    {
        for (declaration, reached) in declarations.iter().zip(reached) {
            if matches!(declaration.kind, Kind::Group { .. }) && !reached {
                findings.push(Finding {
                    severity: Severity::Warning,
                    code: "unreachable_group",
                    line: declaration.line,
                    field: "id",
                    related_line: None,
                });
            }
        }
        warn_shadowed(declarations, coverage, &mut findings);
    } else {
        findings.sort_by_key(|finding| (finding.line, finding.code));
    }
    findings
}

// Visit every group, including unused ones, so any cycle suppresses warnings.
// A child is ready only after all parents have contributed their reachability.
fn propagate_reachability(
    declarations: &[Declaration<'_>],
    ids: &BTreeMap<&str, usize>,
    incoming: &mut [usize],
    reached: &mut [bool],
) -> bool {
    let mut ready: Vec<_> = (0..declarations.len())
        .filter(|&i| incoming[i] == 0)
        .collect();
    while let Some(index) = ready.pop() {
        if let Kind::Group { members, .. } = declarations[index].kind {
            for member in members {
                let child = ids[member];
                reached[child] |= reached[index];
                incoming[child] -= 1;
                if incoming[child] == 0 {
                    ready.push(child);
                }
            }
        }
    }
    incoming.iter().all(|&count| count == 0)
}

/// Merge proven shadowing into the findings for this validated declaration list.
pub(crate) fn warn_shadowed(
    declarations: &[Declaration<'_>],
    coverage: &[Coverage],
    out: &mut Vec<Finding>,
) {
    let is_rule = |index: usize| {
        declarations
            .get(index)
            .is_some_and(|d| matches!(d.kind, Kind::Rule { .. }))
    };
    // One warning per shadowed rule, citing its earliest covering declaration.
    let mut proofs = BTreeMap::new();
    for &Coverage { earlier, later } in coverage {
        if earlier < later && is_rule(earlier) && is_rule(later) {
            let first = proofs.entry(later).or_insert(earlier);
            *first = earlier.min(*first);
        }
    }
    for (later, earlier) in proofs {
        out.push(Finding {
            severity: Severity::Warning,
            code: "shadowed_rule",
            line: declarations[later].line,
            field: "target",
            related_line: Some(declarations[earlier].line),
        });
    }
    out.sort_by_key(|finding| (finding.line, finding.code));
}

#[cfg(test)]
mod tests {
    use super::Kind::*;
    use super::Severity::{Error, Warning};
    use super::*;

    fn line(number: usize) -> NonZeroUsize {
        NonZeroUsize::new(number).unwrap()
    }

    fn at(number: usize, kind: Kind<'_>) -> Declaration<'_> {
        Declaration {
            line: line(number),
            kind,
        }
    }

    fn group<'a>(number: usize, id: &'a str, members: &'a [&'a str]) -> Declaration<'a> {
        at(number, Group { id, members })
    }

    fn rule<'a>(number: usize, id: &'a str, group: &'a str) -> Declaration<'a> {
        at(number, Rule { id, group })
    }

    fn covers(earlier: usize, later: usize) -> Coverage {
        Coverage { earlier, later }
    }

    fn finding(
        severity: Severity,
        code: &'static str,
        number: usize,
        field: &'static str,
        related: Option<usize>,
    ) -> Finding {
        Finding {
            severity,
            code,
            line: line(number),
            field,
            related_line: related.map(line),
        }
    }

    #[test]
    fn duplicates_cite_first_declaration_and_errors_sort_by_line_then_code() {
        let declarations = [
            at(2, Candidate { id: "shared" }),
            rule(4, "first", "missing"),
            group(7, "shared", &["absent"]),
            rule(8, "shared", "shared"),
            group(9, "unused", &["shared"]),
        ];
        assert_eq!(
            diagnose(&declarations, &[covers(1, 3)]),
            [
                finding(Error, "invalid_reference", 4, "group", None),
                finding(Error, "duplicate_id", 7, "id", Some(2)),
                finding(Error, "invalid_reference", 7, "member", None),
                finding(Error, "duplicate_id", 8, "id", Some(2)),
            ]
        );
    }

    #[test]
    fn ambiguous_root_alone_suppresses_both_kinds_of_warning() {
        let declarations = [
            at(2, Candidate { id: "leaf" }),
            group(3, "root", &["leaf"]),
            group(4, "Root", &["leaf"]),
            rule(5, "first", "root"),
            rule(6, "second", "root"),
            at(7, Default { group: "root" }),
            at(8, Candidate { id: "root" }),
        ];
        assert_eq!(
            diagnose(&declarations, &[covers(3, 4)]),
            [finding(Error, "duplicate_id", 8, "id", Some(3))]
        );
    }

    #[test]
    fn wrong_kinds_and_missing_references_do_not_echo_values_or_emit_warnings() {
        let declarations = [
            at(3, Candidate { id: "leaf" }),
            group(5, "unused", &["later", "unknown"]),
            rule(6, "first", "leaf"),
            rule(8, "later", "unused"),
            at(9, Default { group: "leaf" }),
        ];
        assert_eq!(
            diagnose(&declarations, &[covers(2, 3)]),
            [
                finding(Error, "invalid_reference", 5, "member", Some(8)),
                finding(Error, "invalid_reference", 5, "member", None),
                finding(Error, "invalid_reference", 6, "group", Some(3)),
                finding(Error, "invalid_reference", 9, "group", Some(3)),
            ]
        );
    }

    #[test]
    fn reachability_follows_all_members_from_rule_and_default_roots() {
        let declarations = [
            rule(2, "r", "entry"),
            at(4, Default { group: "safe" }),
            group(5, "entry", &["leaf", "nested"]),
            group(6, "nested", &["shared"]),
            group(7, "safe", &["shared"]),
            group(8, "shared", &["leaf"]),
            group(10, "unused", &["shared", "other"]),
            group(11, "other", &["leaf"]),
            at(12, Candidate { id: "leaf" }),
        ];
        assert_eq!(
            diagnose(&declarations, &[]),
            [
                finding(Warning, "unreachable_group", 10, "id", None),
                finding(Warning, "unreachable_group", 11, "id", None),
            ]
        );
    }

    #[test]
    fn unused_parents_do_not_cancel_a_root_or_a_reachable_sibling() {
        let declarations = [
            group(1, "unused", &["entry", "shared"]),
            group(2, "entry", &["shared"]),
            group(3, "shared", &["inner"]),
            group(4, "inner", &["leaf"]),
            group(5, "live", &["shared"]),
            at(6, Candidate { id: "leaf" }),
            rule(7, "r", "live"),
            at(8, Default { group: "entry" }),
        ];
        assert_eq!(
            diagnose(&declarations, &[]),
            [finding(Warning, "unreachable_group", 1, "id", None)]
        );
    }

    #[test]
    fn only_proven_rule_coverage_warns_once_with_the_earliest_witness() {
        let declarations = [
            at(2, Candidate { id: "leaf" }),
            group(3, "root", &["leaf"]),
            rule(5, "broad", "root"),
            rule(6, "overlap", "root"),
            group(7, "inner", &["leaf"]),
            rule(9, "narrow", "inner"),
            at(10, Default { group: "root" }),
        ];
        let evidence = [
            covers(3, 5),
            covers(2, 5),
            covers(2, 5),
            covers(5, 3),
            covers(3, 3),
            covers(1, 3),
            covers(2, 6),
            covers(2, usize::MAX),
        ];
        assert!(diagnose(&declarations, &[]).is_empty());
        assert_eq!(
            diagnose(&declarations, &evidence),
            [finding(Warning, "shadowed_rule", 9, "target", Some(5))]
        );
    }

    #[test]
    fn incomplete_or_ambiguous_graphs_cannot_support_warnings() {
        let root = at(7, Default { group: "root" });
        let declarations = || {
            vec![
                at(1, Candidate { id: "leaf" }),
                group(2, "root", &["leaf"]),
                rule(3, "earlier", "root"),
                rule(4, "later", "root"),
                group(5, "unused", &["leaf"]),
            ]
        };
        let evidence = [covers(2, 3)];
        let mut missing = declarations();
        assert!(diagnose(&missing, &evidence).is_empty());
        missing.push(root);
        assert_eq!(diagnose(&missing, &evidence).len(), 2);
        missing.push(at(8, Default { group: "unused" }));
        assert!(diagnose(&missing, &evidence).is_empty());

        for broken in [group(6, "bad", &[]), group(6, "bad", &["bad"])] {
            let mut input = declarations();
            input.push(broken);
            input.push(at(7, Default { group: "root" }));
            assert!(diagnose(&input, &evidence).is_empty());
        }
    }

    #[test]
    fn renaming_input_tokens_cannot_change_finding_output() {
        let findings = |id, missing| {
            diagnose(
                &[
                    at(1, Candidate { id }),
                    group(2, id, &[missing]),
                    at(3, Default { group: id }),
                ],
                &[],
            )
        };
        let expected = findings("a", "b");
        assert_eq!(expected.len(), 2);
        assert_eq!(findings("PRIVATE_ID", "PRIVATE_REFERENCE"), expected);
    }
}
