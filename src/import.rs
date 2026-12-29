//! Validated, versioned offline configurations.
//!
//! Keep a handle while using its view. Replacement never changes that handle.
//!
//! ```
//! use wayvex::{Action, Target, import::{Imported, Store}};
//!
//! let initial = b"wayvex 1 0 0\ncandidate no reject\ngroup safe no\ndefault safe";
//! let mut store = Store::new(Imported::parse(initial).unwrap());
//! let before = store.active();
//! let view = before.view().unwrap();
//! let next = b"wayvex 2 0 0\ncandidate yes direct\ngroup local first yes\ndefault local";
//! store.replace(next).unwrap();
//! let target = Target::parse("host", "test.example").unwrap();
//! assert_eq!(view.explain(&target).action(), Action::Reject);
//! assert_eq!(store.active().view().unwrap().explain(&target).action(), Action::Direct);
//! ```

mod plan;
mod scenario;
mod syntax;
#[cfg(test)]
mod tests;

use std::sync::Arc;

pub use crate::lint::Severity;
use crate::{Action, Document, Snapshot, Target, lint};
pub(crate) use plan::EvaluationBuffers;
use plan::Plan;
pub(crate) use scenario::CaseSamples;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Version {
    V1,
    V2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorKind {
    TooLarge,
    InvalidUtf8,
    InvalidHeader,
    UnsupportedVersion,
    InvalidV1,
    LimitExceeded,
    InvalidSyntax,
    InvalidReferences,
    InvalidGraph,
}

/// Fixed labels and one-based source locations. Never includes source text.
#[derive(Debug, Eq, PartialEq)]
pub struct Diagnostic(lint::Finding);

impl Diagnostic {
    pub fn severity(&self) -> Severity {
        self.0.severity
    }
    pub fn code(&self) -> &'static str {
        self.0.code
    }
    pub fn field(&self) -> &'static str {
        self.0.field
    }
    pub fn line(&self) -> usize {
        self.0.line.get()
    }
    pub fn related_line(&self) -> Option<usize> {
        self.0.related_line.map(|n| n.get())
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct ImportError {
    kind: ErrorKind,
    diagnostics: Vec<Diagnostic>,
}

impl ImportError {
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Only InvalidReferences carries structural findings.
    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }

    fn new(kind: ErrorKind) -> Self {
        Self {
            kind,
            diagnostics: Vec::new(),
        }
    }
}

enum Validated {
    V1(Document, Box<[u8]>),
    V2(Plan),
}

/// An immutable validated input with its original bytes retained privately.
pub struct Imported {
    data: Validated,
    warnings: Vec<Diagnostic>,
}

impl Imported {
    pub(crate) fn source_bytes(&self) -> &[u8] {
        match &self.data {
            Validated::V1(_, source) => source,
            Validated::V2(plan) => plan.source.as_bytes(),
        }
    }

    /// Dispatch explicitly. The 1 MiB limit applies to this API only.
    ///
    /// A v2 default must name a group. Here the error points from the
    /// default on line 5 to the candidate it names on line 2.
    ///
    /// ```
    /// use wayvex::import::{ErrorKind, Imported};
    ///
    /// let input = "wayvex 2 0 0\n\
    ///              candidate stop reject\n\
    ///              group safe first stop\n\
    ///              group spare first stop\n\
    ///              default stop";
    /// let Err(error) = Imported::parse(input.as_bytes()) else {
    ///     panic!("expected a group reference error");
    /// };
    /// assert_eq!(error.kind(), ErrorKind::InvalidReferences);
    /// let finding = &error.diagnostics()[0];
    /// assert_eq!(finding.code(), "invalid_reference");
    /// assert_eq!((finding.line(), finding.field()), (5, "group"));
    /// assert_eq!(finding.related_line(), Some(2));
    ///
    /// // Correct the default. The unused group is now a warning.
    /// let fixed = input.replace("default stop", "default safe");
    /// let policy = Imported::parse(fixed.as_bytes()).unwrap();
    /// let warning = &policy.warnings()[0];
    /// assert_eq!((warning.line(), warning.code()), (4, "unreachable_group"));
    /// ```
    pub fn parse(bytes: &[u8]) -> Result<Self, ImportError> {
        use ErrorKind::*;
        if bytes.len() > 1_048_576 {
            return Err(ImportError::new(TooLarge));
        }
        let input = std::str::from_utf8(bytes).map_err(|_| ImportError::new(InvalidUtf8))?;
        let mut header = input
            .lines()
            .map(str::split_ascii_whitespace)
            .find(|line| line.clone().next().is_some())
            .ok_or_else(|| ImportError::new(InvalidHeader))?;
        if header.next() != Some("wayvex") {
            return Err(ImportError::new(InvalidHeader));
        }
        let (data, warnings) = match header
            .next()
            .ok_or_else(|| ImportError::new(InvalidHeader))?
        {
            "1" => {
                let doc = Document::parse(input).map_err(|_| ImportError::new(InvalidV1))?;
                doc.snapshot().map_err(|_| ImportError::new(InvalidV1))?;
                (Validated::V1(doc, bytes.into()), Vec::new())
            }
            "2" => {
                let (plan, warnings) = Plan::compile(input)?;
                (Validated::V2(plan), warnings)
            }
            _ => return Err(ImportError::new(UnsupportedVersion)),
        };
        Ok(Self { data, warnings })
    }

    pub fn version(&self) -> Version {
        match self.data {
            Validated::V1(..) => Version::V1,
            Validated::V2(_) => Version::V2,
        }
    }

    pub fn warnings(&self) -> &[Diagnostic] {
        &self.warnings
    }

    /// V1 captures its original header time. V2 reuses the compiled choices.
    pub fn view(&self) -> Result<View<'_>, ImportError> {
        Ok(View(match &self.data {
            Validated::V1(doc, _) => Evaluation::V1(
                doc.snapshot()
                    .map_err(|_| ImportError::new(ErrorKind::InvalidV1))?,
            ),
            Validated::V2(plan) => Evaluation::V2(plan),
        }))
    }
}

/// A single active configuration with exclusive replacement.
pub struct Store(Arc<Imported>);

impl Store {
    pub fn new(initial: Imported) -> Self {
        Self(Arc::new(initial))
    }

    /// The caller owns the lifetime of each retained version.
    pub fn active(&self) -> Arc<Imported> {
        Arc::clone(&self.0)
    }

    /// Complete all fallible validation before changing the active handle.
    pub fn replace(&mut self, bytes: &[u8]) -> Result<(), ImportError> {
        let next = Arc::new(Imported::parse(bytes)?);
        self.0 = next;
        Ok(())
    }
}

enum Evaluation<'a> {
    V1(Snapshot<'a>),
    V2(&'a Plan),
}

pub struct View<'a>(Evaluation<'a>);

impl View<'_> {
    /// The returned outcome borrows the view, independently of the target.
    pub fn explain(&self, target: &Target) -> Outcome<'_> {
        match &self.0 {
            Evaluation::V1(snapshot) => {
                let decision = snapshot.explain(target);
                Outcome {
                    rule: decision.rule(),
                    group: decision.group(),
                    candidate: Some(decision.candidate()),
                    action: decision.action(),
                    reason: decision.reason(),
                }
            }
            Evaluation::V2(plan) => plan.explain(target),
        }
    }
}

/// Descriptive result. Only an unmatched target uses the default group.
pub struct Outcome<'a> {
    rule: Option<&'a str>,
    group: &'a str,
    candidate: Option<&'a str>,
    action: Action,
    reason: &'static str,
}

impl Outcome<'_> {
    pub fn rule(&self) -> Option<&str> {
        self.rule
    }
    pub fn group(&self) -> &str {
        self.group
    }
    /// Absent when latency selection has no eligible member.
    pub fn candidate(&self) -> Option<&str> {
        self.candidate
    }
    pub fn action(&self) -> Action {
        self.action
    }
    pub fn reason(&self) -> &'static str {
        self.reason
    }
}
