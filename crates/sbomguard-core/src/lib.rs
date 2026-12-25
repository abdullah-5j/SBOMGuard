//! Read CycloneDX 1.6 JSON and verify the declared graph of a two-input merge.
mod context;
mod copies;
mod declarations;
mod document;
pub use context::MappingHint;
mod graph;
mod identity;
mod policy;
mod provenance;
pub use policy::{Decision, Policy};
mod reconcile;
pub mod report;
mod scope;
mod wire;
pub use reconcile::{
    reconcile, reconcile_documents, reconcile_documents_with_hints, reconcile_with_hints,
};
pub use report::Reconciliation;
use serde::Serialize;

pub use document::{Declaration, Document, Occurrence, Reference, Resolution};

pub use identity::{Digest, Package};

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", content = "details", rename_all = "snake_case")]
pub enum Finding {
    Duplicate {
        id: String,
        paths: Vec<String>,
    },
    Dangling {
        id: String,
        path: String,
    },
    DuplicateDeclaration {
        id: String,
        paths: Vec<String>,
    },
    ConflictingDeclaration {
        id: String,
        relation: report::Relation,
        paths: Vec<String>,
    },
    RepeatedTarget {
        id: String,
        relation: report::Relation,
        target: String,
        paths: Vec<String>,
    },
    Missing(Package),
    Lost {
        from: Package,
        to: Package,
    },
    Redirected {
        from: Package,
        expected: Package,
        actual: Package,
    },
    Added {
        from: Package,
        to: Package,
    },
    Ambiguous {
        package: Package,
        candidates: Vec<String>,
    },
    ProvidesChanged {
        from: Package,
        to: Package,
        added: bool,
    },
    LostReach {
        root: Package,
        to: Package,
    },
    NewReach {
        root: Package,
        to: Package,
    },
}
impl Finding {
    pub fn is_review(&self) -> bool {
        matches!(
            self,
            Self::NewReach { .. }
                | Self::LostReach { .. }
                | Self::Ambiguous { .. }
                | Self::ConflictingDeclaration { .. }
        )
    }
    pub fn code(&self) -> &'static str {
        match self {
            Self::Duplicate { .. } => "SG001",
            Self::Dangling { .. } => "SG002",
            Self::Missing(_) => "SG003",
            Self::Lost { .. } => "SG004",
            Self::Redirected { .. } => "SG005",
            Self::Added { .. } => "SG006",
            Self::Ambiguous { .. } => "SG007",
            Self::DuplicateDeclaration { .. } => "SG010",
            Self::ConflictingDeclaration { .. } => "SG011",
            Self::RepeatedTarget { .. } => "SG012",
            Self::ProvidesChanged { .. } => "SG013",
            Self::NewReach { .. } => "SG008",
            Self::LostReach { .. } => "SG009",
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy, Serialize)]
pub enum Verdict {
    Pass,
    Review,
    Inconsistent,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Report {
    pub findings: Vec<Finding>,
    pub edges_checked: bool,
    pub coverage_status: report::CoverageStatus,
}

impl Verdict {
    fn from_findings<'a>(findings: impl Iterator<Item = &'a Finding>) -> Self {
        let mut verdict = Self::Pass;
        for finding in findings {
            if !finding.is_review() {
                return Self::Inconsistent;
            }
            verdict = Self::Review;
        }
        verdict
    }
}
impl Report {
    pub fn verdict(&self) -> Verdict {
        Verdict::from_findings(self.findings.iter())
    }
}

/// Compact compatibility API. Use reconcile for the underlying evidence.
pub fn verify(a: &str, b: &str, merged: &str) -> Result<Report, String> {
    reconcile(a, b, merged).map(Reconciliation::into_report)
}

pub fn verify_documents(a: &Document, b: &Document, merged: &Document) -> Result<Report, String> {
    reconcile_documents(a, b, merged).map(Reconciliation::into_report)
}
