//! Bounded v2 syntax. Keep declarations in source order until validation ends.

use super::ErrorKind::{self, InvalidSyntax, LimitExceeded};
use crate::{Target, matcher::Matcher};
use std::num::NonZeroUsize;

pub(super) struct Body<'a> {
    pub now: u64,
    pub max_age: u64,
    pub rows: Vec<Row<'a>>,
}

pub(super) struct Row<'a> {
    pub line: NonZeroUsize,
    pub item: Item<'a>,
}

pub(super) enum Item<'a> {
    Candidate {
        id: &'a str,
        value: Candidate,
    },
    Group {
        id: &'a str,
        mode: Mode<'a>,
        members: Vec<&'a str>,
    },
    Rule {
        id: &'a str,
        predicate: Predicate,
        group: &'a str,
    },
    Default {
        group: &'a str,
    },
}

pub(super) enum Candidate {
    Direct,
    Reject,
    Route(Option<Sample>),
}

pub(super) struct Sample {
    pub at: u64,
    pub up: bool,
    pub latency: Option<u64>,
}

#[derive(Clone, Copy)]
pub(super) enum Mode<'a> {
    First,
    Explicit(&'a str),
    Latency,
}

pub(super) enum Predicate {
    Exact(Target),
    Pattern(Matcher),
}

fn number(value: &str) -> Result<u64, ErrorKind> {
    if (value.starts_with('0') && value.len() > 1) || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(InvalidSyntax);
    }
    value.parse().map_err(|_| InvalidSyntax)
}

fn identifier(id: &str) -> Result<&str, ErrorKind> {
    if !(1..=64).contains(&id.len())
        || id == "-"
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(InvalidSyntax);
    }
    Ok(id)
}

fn candidate(fields: &[&str]) -> Result<Candidate, ErrorKind> {
    match fields {
        ["direct"] => Ok(Candidate::Direct),
        ["reject"] => Ok(Candidate::Reject),
        ["route"] => Ok(Candidate::Route(None)),
        ["route", at, state @ ("up" | "down"), rest @ ..] if rest.len() <= 1 => {
            Ok(Candidate::Route(Some(Sample {
                at: number(at)?,
                up: *state == "up",
                latency: rest.first().map(|ms| number(ms)).transpose()?,
            })))
        }
        _ => Err(InvalidSyntax),
    }
}

fn predicate(kind: &str, value: &str) -> Result<Predicate, ErrorKind> {
    match kind {
        "host" | "ip" => Target::parse(kind, value)
            .map(Predicate::Exact)
            .map_err(|_| InvalidSyntax),
        "suffix" => Matcher::suffix(value)
            .map(Predicate::Pattern)
            .map_err(|_| InvalidSyntax),
        "cidr" => Matcher::cidr(value)
            .map(Predicate::Pattern)
            .map_err(|_| InvalidSyntax),
        _ => Err(InvalidSyntax),
    }
}

const MAX_MEMBERS: usize = 256;

#[derive(Default)]
struct Budget {
    groups: usize,
    rules: usize,
    edges: usize,
}

impl Budget {
    fn declaration<'a>(&mut self, fields: &[&'a str]) -> Result<Item<'a>, ErrorKind> {
        match fields.first() {
            Some(&"group") => self.groups += 1,
            Some(&"rule") => self.rules += 1,
            _ => {}
        }
        if self.groups > 1024 || self.rules > 512 {
            return Err(LimitExceeded);
        }

        Ok(match fields {
            ["candidate", id, rest @ ..] => Item::Candidate {
                id: identifier(id)?,
                value: candidate(rest)?,
            },
            ["group", id, rest @ ..] => {
                let (mode, tail) = match rest {
                    ["first", members @ ..] => (Mode::First, members),
                    ["explicit", selected, members @ ..] => (Mode::Explicit(selected), members),
                    ["latency", members @ ..] => (Mode::Latency, members),
                    _ => return Err(InvalidSyntax),
                };
                if tail.is_empty() {
                    return Err(InvalidSyntax);
                }
                self.edges += tail.len();
                if tail.len() > MAX_MEMBERS || self.edges > 16_384 {
                    return Err(LimitExceeded);
                }
                if let Mode::Explicit(selected) = mode {
                    identifier(selected)?;
                }
                let id = identifier(id)?;
                for member in tail {
                    identifier(member)?;
                }
                Item::Group {
                    id,
                    mode,
                    members: tail.to_vec(),
                }
            }
            ["rule", id, kind, target, group] => Item::Rule {
                id: identifier(id)?,
                predicate: predicate(kind, target)?,
                group: identifier(group)?,
            },
            ["default", group] => Item::Default {
                group: identifier(group)?,
            },
            _ => return Err(InvalidSyntax),
        })
    }
}

pub(super) fn parse(input: &str) -> Result<Body<'_>, ErrorKind> {
    // str::lines strips a CR only as part of CRLF. Check all lengths before syntax.
    if input.lines().any(|line| line.len() > 16_384) {
        return Err(LimitExceeded);
    }
    let mut header = None;
    let mut rows = Vec::new();
    let mut budget = Budget::default();
    // Rows borrow the input, so one token buffer can serve every declaration.
    let mut fields = Vec::new();
    for (index, line) in input.lines().enumerate() {
        if !line.bytes().all(|b| matches!(b, b' '..=b'~' | b'\t')) {
            return Err(InvalidSyntax);
        }
        let mut tokens = line.split_ascii_whitespace();
        if tokens.clone().next().is_none() {
            continue;
        }
        if header.is_none() {
            let (Some("wayvex"), Some("2"), Some(now), Some(age), None) = (
                tokens.next(),
                tokens.next(),
                tokens.next(),
                tokens.next(),
                tokens.next(),
            ) else {
                return Err(InvalidSyntax);
            };
            header = Some((number(now)?, number(age)?));
            continue;
        }
        if rows.len() == 4096 {
            return Err(LimitExceeded);
        }
        // The longest form has four prefix tokens and MAX_MEMBERS members.
        // One extra token guarantees rejection by arity or budget, preserving
        // the same error precedence without buffering an entire malformed line.
        fields.clear();
        fields.extend(tokens.take(4 + MAX_MEMBERS + 1));
        let item = budget.declaration(&fields)?;
        rows.push(Row {
            line: NonZeroUsize::new(index + 1).unwrap(),
            item,
        });
    }
    let (now, max_age) = header.ok_or(InvalidSyntax)?;
    Ok(Body { now, max_age, rows })
}
