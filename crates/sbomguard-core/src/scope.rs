//! Direct checks compare like with like. Exclude both sides of an uncertain
//! correspondence so dropping a link on one side cannot manufacture a delta.
use crate::{
    Document, Package, Resolution,
    graph::{Graph, Hop},
    report::*,
};
use std::collections::BTreeSet;

#[derive(Default)]
pub(crate) struct Scope<'a> {
    uncertain: BTreeSet<&'a Package>,
    // Resolved merged links remain direct evidence even if a sibling is broken.
    resolved_output: BTreeSet<(Relation, &'a Package, &'a Package)>,
    broken_sources: BTreeSet<(Relation, &'a Package)>,
    broken_targets: BTreeSet<(Relation, &'a Package)>,
    broken_relations: BTreeSet<Relation>,
    /// A truncated neighborhood cannot establish a unique redirect.
    pub incomplete: BTreeSet<&'a Package>,
    pub unsafe_paths: BTreeSet<&'a Package>,
}

impl<'a> Scope<'a> {
    pub fn new(mappings: &'a [Mapping], out: &Graph<'a>, doc: &'a Document) -> Self {
        let mut s = Self::default();
        for m in mappings {
            if matches!(m.status, MatchStatus::Ambiguous | MatchStatus::Blocked) {
                s.uncertain
                    .extend(m.sources.iter().chain(&m.candidates).map(|n| &n.package));
            }
        }
        s.uncertain.extend(out.duplicate_keys.iter().copied());
        if !out.unresolved.is_empty() {
            s.resolved_output.extend(
                out.hops
                    .iter()
                    .map(|h| (h.relation, &h.from.package, &h.to.package)),
            );
        }
        for link in &out.unresolved {
            // The other endpoint bounds which losses a broken declaration
            // might explain. No identifiable endpoint means no safe bound.
            match (doc.resolve(&link.from.id), doc.resolve(&link.to.id)) {
                (Resolution::Unique(from), _) => {
                    s.broken_sources.insert((link.relation, &from.package));
                    if link.relation == Relation::DependsOn {
                        s.unsafe_paths.insert(&from.package);
                    }
                }
                (_, Resolution::Unique(to)) => {
                    s.broken_targets.insert((link.relation, &to.package));
                }
                _ => {
                    s.broken_relations.insert(link.relation);
                }
            }
        }
        s
    }

    pub fn exclude(&mut self, hop: &Hop<'a>) -> Option<&'static str> {
        let (rel, from, to) = (hop.relation, &hop.from.package, &hop.to.package);
        let reason = if self.uncertain.contains(from) || self.uncertain.contains(to) {
            "Endpoint identity or a competing output candidate is unresolved."
        } else if hop.role != Role::Merged
            && (self.broken_relations.contains(&rel)
                || self.broken_sources.contains(&(rel, from))
                || self.broken_targets.contains(&(rel, to)))
            && !self.resolved_output.contains(&(rel, from, to))
        {
            "A broken reference could account for this relationship."
        } else {
            return None;
        };
        if rel == Relation::DependsOn {
            self.incomplete.insert(from);
            self.unsafe_paths.insert(from);
        }
        Some(reason)
    }

    pub fn unsafe_node(&self, p: &Package) -> bool {
        self.broken_relations.contains(&Relation::DependsOn)
            || self.uncertain.contains(p)
            || self.unsafe_paths.contains(p)
    }
}

impl Coverage {
    pub(crate) fn summarize(
        sources: &[&Graph],
        out: &Graph,
        skipped: &[SkippedLink],
        blocked: bool,
    ) -> Self {
        let source_total = sources.iter().map(|g| g.hops.len()).sum::<usize>();
        let merged_total = out.hops.len() + out.unresolved.len();
        let source_skipped = skipped
            .iter()
            .filter(|l| l.document != Role::Merged)
            .count();
        let merged_skipped = skipped.len() - source_skipped;
        let total = source_total + merged_total;
        let checked = total - skipped.len();
        let status = if !blocked && skipped.is_empty() {
            CoverageStatus::Complete
        } else if checked > 0 {
            CoverageStatus::Partial
        } else {
            CoverageStatus::Withheld
        };
        Self {
            status,
            sources: LinkCount {
                checked: source_total - source_skipped,
                skipped: source_skipped,
            },
            merged: LinkCount {
                checked: merged_total - merged_skipped,
                skipped: merged_skipped,
            },
            checked,
            total,
            percent: (total != 0)
                .then(|| ((checked as u128 * 10000 / total as u128) as f64) / 100.0),
        }
    }
}
