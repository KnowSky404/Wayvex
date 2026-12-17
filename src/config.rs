use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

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
    Route(Option<Sample>),
}

pub struct Sample {
    pub at: u64,
    pub up: bool,
}

pub struct Rule {
    pub id: String,
    pub target: Target,
    pub group: String,
}

pub struct Config {
    pub now: u64,
    pub max_age: u64,
    pub candidates: BTreeMap<String, Candidate>,
    pub groups: BTreeMap<String, Vec<String>>,
    pub rules: Vec<Rule>,
    pub default: String,
}

fn seconds(s: &str) -> Result<u64, String> {
    s.parse().map_err(|_| "expected unsigned seconds".into())
}

pub fn parse(input: &str) -> Result<Config, String> {
    let mut lines = input.lines().enumerate().filter_map(|(i, line)| {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        (!fields.is_empty()).then_some((i + 1, fields))
    });
    let Some((_, header)) = lines.next() else {
        return Err("missing header".into());
    };
    let ["wayvex", "1", now, age] = header.as_slice() else {
        return Err("expected wayvex 1 NOW MAX_AGE".into());
    };
    let mut config = Config {
        now: seconds(now)?,
        max_age: seconds(age)?,
        candidates: BTreeMap::new(),
        groups: BTreeMap::new(),
        rules: Vec::new(),
        default: String::new(),
    };
    let mut ids = BTreeSet::new();
    for (line, fields) in lines {
        if let ["default", group] = fields.as_slice() {
            if !config.default.is_empty() {
                return Err(format!("line {line}: duplicate default"));
            }
            config.default = group.to_string();
            continue;
        }
        let [kind, id, args @ ..] = fields.as_slice() else {
            return Err(format!("line {line}: incomplete declaration"));
        };
        if !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            || *id == "-"
        {
            return Err(format!("line {line}: invalid ID"));
        }
        if !ids.insert(*id) {
            return Err(format!("line {line}: duplicate ID {id}"));
        }
        config
            .declare(kind, id, args)
            .map_err(|e| format!("line {line}: {e}"))?;
    }
    if config.default.is_empty() {
        return Err("missing default".into());
    }
    for group in std::iter::once(&config.default).chain(config.rules.iter().map(|r| &r.group)) {
        if !config.groups.contains_key(group) {
            return Err(format!("unknown group {group}"));
        }
    }
    Ok(config)
}

impl Config {
    fn declare(&mut self, kind: &str, id: &str, args: &[&str]) -> Result<(), String> {
        match (kind, args) {
            ("candidate", _) => {
                let candidate = match args {
                    ["direct"] => Candidate::Direct,
                    ["reject"] => Candidate::Reject,
                    ["route"] => Candidate::Route(None),
                    ["route", at, state @ ("up" | "down")] => {
                        let at = seconds(at)?;
                        if at > self.now {
                            return Err("future sample".into());
                        }
                        Candidate::Route(Some(Sample {
                            at,
                            up: *state == "up",
                        }))
                    }
                    _ => return Err("invalid candidate".into()),
                };
                self.candidates.insert(id.into(), candidate);
            }
            ("group", []) => return Err(format!("empty group {id}")),
            ("group", members) => {
                self.groups
                    .insert(id.into(), members.iter().map(|s| s.to_string()).collect());
            }
            ("rule", [kind, value, group]) => self.rules.push(Rule {
                id: id.into(),
                target: Target::parse(kind, value)?,
                group: group.to_string(),
            }),
            _ => return Err("invalid declaration".into()),
        }
        Ok(())
    }
}
