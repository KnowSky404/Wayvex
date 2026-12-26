//! Offline evaluation of Wayvex v1 snapshots.
//!
//! Parse once, validate the whole graph, then reuse the immutable view.
//!
//! ```
//! use wayvex::{Action, Document, Target};
//!
//! let input = "wayvex 1 100 10\ncandidate deny reject\ngroup safe deny\ndefault safe";
//! let document = Document::parse(input)?;
//! let snapshot = document.snapshot()?;
//! let target = Target::parse("host", "office.example")?;
//! assert_eq!(snapshot.explain(&target).action(), Action::Reject);
//! # Ok::<(), String>(())
//! ```

mod config;
#[cfg(test)]
mod fixture;
#[cfg(test)]
mod lint;
// Keep the new predicates private until the versioned import path is integrated.
#[cfg(test)]
mod matcher;
mod policy;
#[cfg(test)]
mod strategy;
#[cfg(test)]
mod vless_header;

pub use policy::{Action, Visit};

/// How much of a v1 configuration error to expose.
#[derive(Clone, Copy)]
pub enum ErrorMode {
    /// Use a fixed message for all failures.
    Redacted,
    /// Identify malformed header fields without echoing their values.
    Header,
    /// Preserve plain v1 CLI messages. These may contain input tokens.
    Legacy,
}

impl ErrorMode {
    fn body_error(self, message: String) -> String {
        match self {
            Self::Legacy => message,
            Self::Header | Self::Redacted => "invalid configuration".into(),
        }
    }
}

/// Owned v1 input. Call [`Document::snapshot`] to validate before use.
pub struct Document {
    config: config::Config,
    errors: ErrorMode,
}

impl Document {
    /// Parse v1 declarations with redacted errors.
    pub fn parse(input: &str) -> Result<Self, String> {
        Self::parse_with_errors(input, ErrorMode::Redacted)
    }

    /// Select error detail for both parsing and snapshot creation.
    pub fn parse_with_errors(input: &str, errors: ErrorMode) -> Result<Self, String> {
        let config = match errors {
            ErrorMode::Header => config::parse_with_diagnostics(input)?,
            _ => config::parse(input).map_err(|e| errors.body_error(e))?,
        };
        Ok(Self { config, errors })
    }

    /// Validate all groups and capture availability at the document's evaluation time.
    /// Reuse the result across queries to avoid recomputing the choices.
    pub fn snapshot(&self) -> Result<Snapshot<'_>, String> {
        let config = &self.config;
        let policy =
            policy::Policy::compile(&config.graph).map_err(|e| self.errors.body_error(e))?;
        let view = policy
            .runtime()
            .capture(&config.health, || config.now)
            .map_err(|e| self.errors.body_error(e))?;
        Ok(Snapshot(view))
    }
}

/// A validated host name or IP address. Parsing never performs a lookup.
pub struct Target(config::Target);

impl Target {
    /// Accept the v1 target kinds `host` and `ip`.
    pub fn parse(kind: &str, value: &str) -> Result<Self, String> {
        config::Target::parse(kind, value).map(Self)
    }
}

/// Validated choices for one immutable v1 view.
pub struct Snapshot<'a>(policy::Snapshot<'a>);

impl Snapshot<'_> {
    /// Count all rules, including shadowed declarations.
    pub fn rule_count(&self) -> usize {
        self.0.rule_count()
    }

    /// Count all groups, including unused groups.
    pub fn group_count(&self) -> usize {
        self.0.group_count()
    }

    /// Describe the first match or the default without taking any action.
    pub fn explain(&self, target: &Target) -> Decision<'_> {
        Decision(self.0.explain(&target.0))
    }
}

/// Read-only result borrowing the choices used to produce its trace.
pub struct Decision<'a>(policy::Decision<'a>);

impl<'a> Decision<'a> {
    /// Matched rule ID, or `None` for the default.
    pub fn rule(&self) -> Option<&'a str> {
        self.0.rule
    }

    /// Selected group ID.
    pub fn group(&self) -> &'a str {
        self.0.group
    }

    /// Selected candidate, or the first failed leaf when unavailable.
    pub fn candidate(&self) -> &'a str {
        self.0.candidate
    }

    /// Descriptive outcome. No route is opened.
    pub fn action(&self) -> Action {
        self.0.action
    }

    /// The v1 reason for the selected or unavailable candidate.
    pub fn reason(&self) -> &'static str {
        self.0.reason
    }

    /// Walk recorded choices by depth, public ID and visit kind. Bound consumption
    /// with `take` when shared groups can expand into many visits.
    pub fn trace(&self) -> impl Iterator<Item = (usize, &'a str, Visit)> {
        self.0.trace()
    }
}
