use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Debug, PartialEq)]
pub enum Target {
    Host(String),
    Ip(IpAddr),
}

impl Target {
    pub fn parse(kind: &str, value: &str) -> Result<Self, String> {
        match kind {
            "ip" => value
                .parse()
                .map(Self::Ip)
                .map_err(|_| "invalid IP address".into()),
            "host"
                if value.len() <= 253
                    && value.split('.').all(|label| {
                        (1..=63).contains(&label.len())
                            && !label.starts_with('-')
                            && !label.ends_with('-')
                            && label
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    }) =>
            {
                Ok(Self::Host(value.to_ascii_lowercase()))
            }
            "host" => Err("invalid host name".into()),
            _ => Err("expected host or ip".into()),
        }
    }
}

pub enum Candidate {
    Direct,
    Reject,
    Route,
}

#[derive(Clone, PartialEq)]
pub struct Sample {
    pub at: u64,
    pub up: bool,
}

pub struct Rule {
    pub id: String,
    pub target: Target,
    pub group: String,
}

#[derive(Clone, PartialEq)]
pub struct Health<K: Ord = String> {
    pub revision: u64,
    pub samples: BTreeMap<K, Sample>,
}

pub struct Config {
    pub now: u64,
    pub health: Health,
    pub graph: Graph,
}

pub struct Graph {
    pub max_age: u64,
    pub candidates: BTreeMap<Arc<str>, Candidate>,
    pub groups: BTreeMap<String, Box<[Arc<str>]>>,
    pub rules: Vec<Rule>,
    pub default: String,
}

fn seconds(s: &str) -> Result<u64, &'static str> {
    s.parse().map_err(|_| "expected unsigned seconds")
}

pub fn parse(input: &str) -> Result<Config, String> {
    parse_inner(input, false)
}

pub fn parse_with_diagnostics(input: &str) -> Result<Config, String> {
    parse_inner(input, true)
}

fn parse_inner(input: &str, diagnostics: bool) -> Result<Config, String> {
    let mut lines = input.lines().enumerate().filter_map(|(i, line)| {
        let line = line.trim_ascii();
        (!line.is_empty()).then_some((i + 1, line))
    });
    let (line, header) = lines.next().unwrap_or((1, ""));
    // One extra field is sufficient to reject an oversized header.
    let header: Vec<_> = header.split_ascii_whitespace().take(5).collect();
    let error = |field: &'static str, reason: &'static str| {
        if diagnostics {
            format!("line {line}: field {field}: {reason}")
        } else {
            reason.to_owned()
        }
    };
    let (now, max_age) = match header.as_slice() {
        [] => return Err(error("HEADER", "missing header")),
        ["wayvex", "1", now, age] => (
            seconds(now).map_err(|e| error("NOW", e))?,
            seconds(age).map_err(|e| error("MAX_AGE", e))?,
        ),
        fields => {
            let field = match fields {
                ["wayvex", "1"] => "NOW",
                ["wayvex", "1", _] => "MAX_AGE",
                ["wayvex", "1", ..] => "EXTRA",
                ["wayvex", ..] => "VERSION",
                _ => "MAGIC",
            };
            return Err(error(field, "expected wayvex 1 NOW MAX_AGE"));
        }
    };

    let result = parse_body(now, max_age, lines);
    if diagnostics {
        result.map_err(|_| "invalid configuration".into())
    } else {
        result
    }
}

fn parse_body<'a>(
    now: u64,
    max_age: u64,
    lines: impl Iterator<Item = (usize, &'a str)>,
) -> Result<Config, String> {
    let mut config = Config {
        now,
        health: Health {
            revision: 1,
            samples: BTreeMap::new(),
        },
        graph: Graph {
            max_age,
            candidates: BTreeMap::new(),
            groups: BTreeMap::new(),
            rules: Vec::new(),
            default: String::new(),
        },
    };
    let mut ids = BTreeSet::new();
    for (line, text) in lines {
        let mut fields = text.split_ascii_whitespace();
        let (Some(kind), Some(id)) = (fields.next(), fields.next()) else {
            return Err(format!("line {line}: incomplete declaration"));
        };
        if kind == "default" && fields.clone().next().is_none() {
            if !config.graph.default.is_empty() {
                return Err(format!("line {line}: duplicate default"));
            }
            config.graph.default = id.to_string();
            continue;
        }
        if !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            || id == "-"
        {
            return Err(format!("line {line}: invalid ID"));
        }
        if !ids.insert(id) {
            return Err(format!("line {line}: duplicate ID {id}"));
        }
        config
            .declare(kind, id, fields)
            .map_err(|e| format!("line {line}: {e}"))?;
    }
    if config.graph.default.is_empty() {
        return Err("missing default".into());
    }
    Ok(config)
}

impl Config {
    fn declare(
        &mut self,
        kind: &str,
        id: &str,
        fields: std::str::SplitAsciiWhitespace<'_>,
    ) -> Result<(), String> {
        let graph = &mut self.graph;
        if kind == "group" {
            // Count without storing a second copy of the member list.
            let count = fields.clone().count();
            if count == 0 {
                return Err(format!("empty group {id}"));
            }
            // Share a run even before its declaration. Never collapse visits
            // or resolve unknown references until graph compilation.
            let mut members: Vec<Arc<str>> = Vec::with_capacity(count);
            for name in fields {
                let shared = members
                    .last()
                    .filter(|id| id.as_ref() == name)
                    .or_else(|| graph.candidates.get_key_value(name).map(|(id, _)| id));
                members.push(shared.cloned().unwrap_or_else(|| Arc::from(name)));
            }
            graph.groups.insert(id.into(), members.into_boxed_slice());
            return Ok(());
        }
        // A fourth argument is enough to reject either fixed-arity declaration.
        let mut args = [""; 4];
        let mut len = 0;
        for field in fields.take(args.len()) {
            args[len] = field;
            len += 1;
        }
        match (kind, &args[..len]) {
            ("candidate", args) => {
                let candidate = match args {
                    ["direct"] => Candidate::Direct,
                    ["reject"] => Candidate::Reject,
                    ["route"] => Candidate::Route,
                    ["route", at, state @ ("up" | "down")] => {
                        let at = seconds(at)?;
                        if at > self.now {
                            return Err("future sample".into());
                        }
                        self.health.samples.insert(
                            id.into(),
                            Sample {
                                at,
                                up: *state == "up",
                            },
                        );
                        Candidate::Route
                    }
                    _ => return Err("invalid candidate".into()),
                };
                graph.candidates.insert(id.into(), candidate);
            }
            ("rule", [kind, value, group]) => graph.rules.push(Rule {
                id: id.into(),
                target: Target::parse(kind, value)?,
                group: group.to_string(),
            }),
            _ => return Err("invalid declaration".into()),
        }
        Ok(())
    }
}
