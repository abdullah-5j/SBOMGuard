//! Owned evidence for one verification. Document roles refer to argument positions.
use crate::{Finding, Occurrence, Package, Report, Verdict};
use serde::Serialize;

#[derive(Clone, Copy, Debug, serde::Deserialize, Serialize, Eq, PartialEq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    SourceA,
    SourceB,
    Merged,
}

#[derive(Clone, Copy, Debug, Serialize, Eq, PartialEq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum Relation {
    DependsOn,
    Provides,
}

#[derive(Clone, Debug, Serialize)]
pub struct Location {
    pub document: Role,
    pub pointer: String,
    pub bom_ref: Option<String>,
    pub package: Package,
}
impl Location {
    pub(crate) fn new(document: Role, node: &Occurrence) -> Self {
        Self {
            document,
            pointer: node.pointer.clone(),
            bom_ref: node.bom_ref.clone(),
            package: node.package.clone(),
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum MatchStatus {
    Exact,
    Contextual,
    Supplied,
    Shared,
    Ambiguous,
    Missing,
    Blocked,
}

/// Evidence for a candidate of a single-source identity. Counts only include
/// independently matched neighbors. They never decide which links to verify.
#[derive(Debug, Serialize)]
pub struct CandidateEvidence {
    pub pointer: String,
    pub same_purl: bool,
    pub shared_digest: bool,
    pub both_roots: bool,
    pub matched_ancestors: usize,
    pub incoming_neighbors: usize,
    pub outgoing_neighbors: usize,
    pub blocked_reason: Option<&'static str>,
}

impl std::fmt::Display for CandidateEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "PURL match {} · shared digest {} · both roots {} · {} matched ancestors · {} common incoming and {} common outgoing neighbors",
            self.same_purl,
            self.shared_digest,
            self.both_roots,
            self.matched_ancestors,
            self.incoming_neighbors,
            self.outgoing_neighbors
        )?;
        if let Some(reason) = self.blocked_reason {
            write!(f, " · {reason}")?;
        }
        Ok(())
    }
}

/// One row per source package key. Shared matches make no per-copy claim.
#[derive(Debug, Serialize)]
pub struct Mapping {
    pub status: MatchStatus,
    pub reason: &'static str,
    pub sources: Vec<Location>,
    pub candidates: Vec<Location>,
    /// For a contextual or supplied match, the selected merged JSON pointer.
    pub selected: Option<String>,
    pub evidence: Vec<CandidateEvidence>,
}

/// The reference pointer addresses the ID inside a declaration.
/// The definition pointer addresses the component or service object.
#[derive(Clone, Debug, Serialize)]
pub struct Endpoint {
    pub name: String,
    pub bom_ref: String,
    pub definition: String,
    pub reference: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Link {
    pub document: Role,
    pub relation: Relation,
    pub from: Endpoint,
    pub to: Endpoint,
}

#[derive(Clone, Copy, Debug, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Preserved,
    Lost,
    Added,
    Exempt,
}

/// A package-level comparison retains every underlying declaration.
#[derive(Debug, Serialize)]
pub struct Relationship {
    pub change: Change,
    pub before: Vec<Link>,
    pub after: Vec<Link>,
}

#[derive(Clone, Copy, Debug, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Observed,
    Inferred,
    Unresolved,
}

#[derive(Debug, Serialize)]
pub struct Diagnostic {
    pub code: &'static str,
    pub level: &'static str,
    pub confidence: Confidence,
    pub reason: &'static str,
    #[serde(flatten)]
    pub finding: Finding,
    /// Index into mappings for identity problems.
    pub mapping: Option<usize>,
    /// Module whose reachable set changed.
    pub module: Option<Role>,
    /// For a gain, a path in the other source to the same coordinate, if any.
    /// Does not establish identical builds or causality.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub other_source_path: Vec<Link>,
    /// For reachability findings these links form an ordered shortest path.
    pub before: Vec<Link>,
    pub after: Vec<Link>,
}

impl Diagnostic {
    pub(crate) fn new(finding: Finding) -> Self {
        use Confidence::*;
        let (confidence, reason) = match &finding {
            Finding::DuplicateDeclaration { .. } => (
                Observed,
                "The same dependency declaration occurs more than once.",
            ),
            Finding::ConflictingDeclaration { .. } => (
                Observed,
                "Rows for this reference declare different target sets. Comparison considers all declared links.",
            ),
            Finding::RepeatedTarget { .. } => (
                Observed,
                "A target appears more than once in the same relationship list.",
            ),
            Finding::Duplicate { .. } => (Observed, "The merged ID has multiple definitions."),
            Finding::Dangling { .. } => (
                Observed,
                "The merged reference has no inventory definition.",
            ),
            Finding::Missing(_) => (Observed, "No compatible output occurrence was found."),
            Finding::Ambiguous { .. } => (
                Unresolved,
                "The available identity evidence cannot establish a unique match.",
            ),
            Finding::Lost { .. } => (
                Observed,
                "This declared dependency is absent from the merged graph.",
            ),
            Finding::Added { .. } => (Observed, "Neither source declared this dependency."),
            Finding::Redirected { .. } => (
                Inferred,
                "One target disappeared and one appeared for the same package. The pairing is inferred.",
            ),
            Finding::ProvidesChanged { .. } => {
                (Observed, "The declared provides relationship changed.")
            }
            Finding::NewReach { .. } => (
                Observed,
                "Only the merged module reaches this package within its root boundary.",
            ),
            Finding::LostReach { .. } => (
                Observed,
                "Only the original module reaches this package within its root boundary.",
            ),
        };
        Self {
            code: finding.code(),
            level: if finding.is_review() {
                "review"
            } else {
                "error"
            },
            confidence,
            reason,
            finding,
            mapping: None,
            module: None,
            other_source_path: vec![],
            before: vec![],
            after: vec![],
        }
    }
}

/// A narrower graph observation when full build-level comparison was withheld.
/// The two anchors locate declarations, never individual builds.
#[derive(Debug, Serialize)]
pub struct ProvenanceCheck {
    pub merged_anchor: Location,
    /// A source-exclusive retained descendant supporting output-only root version enrichment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_support: Option<String>,
    /// Number of exclusive versioned packages retained for a previously isolated file root.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isolated_inventory: Option<usize>,
    pub boundary: String,
    pub versioned_before: usize,
    pub versioned_after: usize,
}

/// Evidence from skipped links. A coordinate may represent several builds.
#[derive(Debug, Serialize)]
pub struct CoordinateChange {
    pub from_purl: String,
    pub to_purl: String,
    pub change: Change,
    pub witness: Link,
}

#[derive(Debug, Serialize)]
pub struct ModuleCheck {
    pub document: Role,
    pub source_root: Option<Location>,
    pub merged_root: Option<Location>,
    pub skipped_reason: Option<&'static str>,
    pub reachable_before: Option<usize>,
    pub reachable_after: Option<usize>,
    pub provenance: Option<ProvenanceCheck>,
}

/// Complete is reserved for a comparison with no identity or ID blockers.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageStatus {
    Complete,
    Partial,
    Withheld,
}

#[derive(Debug, Default, Serialize)]
pub struct LinkCount {
    pub checked: usize,
    pub skipped: usize,
}
impl LinkCount {
    pub fn total(&self) -> usize {
        self.checked + self.skipped
    }
}

#[derive(Debug, Serialize)]
pub struct Coverage {
    pub status: CoverageStatus,
    /// Counts are per declared target, before deduplication.
    pub sources: LinkCount,
    pub merged: LinkCount,
    pub checked: usize,
    pub total: usize,
    /// Null for an inventory with no targets. Rounded down to two decimals.
    pub percent: Option<f64>,
}

impl std::fmt::Display for Coverage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:?} | {} of {} declared link occurrences checked",
            self.status, self.checked, self.total
        )?;
        if let Some(p) = self.percent {
            write!(f, " ({p:.2}%)")?;
        }
        write!(f, ", {} skipped", self.total - self.checked)
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct SkippedLink {
    pub document: Role,
    pub relation: Relation,
    pub from: crate::Reference,
    pub to: crate::Reference,
    pub reason: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Reconciliation {
    pub report_version: u8,
    pub verdict: Verdict,
    /// True only for complete comparison. See coverage for partial results.
    pub edges_checked: bool,
    pub coverage: Coverage,
    pub skipped_links: Vec<SkippedLink>,
    pub mappings: Vec<Mapping>,
    /// None means comparison was withheld. Some(empty) means no declared links.
    pub relationships: Option<Vec<Relationship>>,
    pub modules: Vec<ModuleCheck>,
    pub coordinate_changes: Vec<CoordinateChange>,
    pub findings: Vec<Diagnostic>,
}
impl Reconciliation {
    pub fn into_report(self) -> Report {
        Report {
            edges_checked: self.edges_checked,
            coverage_status: self.coverage.status,
            findings: self.findings.into_iter().map(|d| d.finding).collect(),
        }
    }
}
