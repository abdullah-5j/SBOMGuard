//! Reconcile declarations once, keeping the supporting occurrences on each side.
use crate::{Document, Finding, Package, Verdict, graph::Graph, report::*, scope::Scope};
use std::collections::{BTreeMap, BTreeSet};

/// Compare two source inventories with their merged output, preserving evidence.
///
/// Invalid inputs return an error. A well-formed merge with discrepancies returns a report.
///
/// ```
/// use sbomguard_core::{reconcile, Verdict};
/// # let a = include_str!("../../../examples/phase04/a.json");
/// # let b = include_str!("../../../examples/phase04/b.json");
/// # let merged = include_str!("../../../examples/phase04/merged.json");
/// let report = reconcile(a, b, merged)?;
/// for finding in &report.findings {
///     println!("{} {}", finding.code, finding.reason);
/// }
/// # assert_eq!(report.verdict, Verdict::Review);
/// # Ok::<(), String>(())
/// ```
pub fn reconcile(a: &str, b: &str, merged: &str) -> Result<Reconciliation, String> {
    reconcile_with_hints(a, b, merged, &[])
}

/// Compare with caller-provided, independently verified occurrence assignments.
pub fn reconcile_with_hints(
    a: &str,
    b: &str,
    merged: &str,
    hints: &[crate::MappingHint],
) -> Result<Reconciliation, String> {
    let parse = |s: &str, label: &str| Document::parse(s).map_err(|e| format!("{label}: {e}"));
    reconcile_documents_with_hints(
        &parse(a, "source A")?,
        &parse(b, "source B")?,
        &parse(merged, "merged")?,
        hints,
    )
}

/// Reuse parsed inputs. The returned locations and links own their evidence.
/// Document roles follow the input order, so callers can attach their own filenames.
pub fn reconcile_documents(
    a: &Document,
    b: &Document,
    merged: &Document,
) -> Result<Reconciliation, String> {
    reconcile_documents_with_hints(a, b, merged, &[])
}

pub fn reconcile_documents_with_hints(
    a: &Document,
    b: &Document,
    merged: &Document,
    hints: &[crate::MappingHint],
) -> Result<Reconciliation, String> {
    let docs = [a, b, merged];
    let a = Graph::build(a, Role::SourceA);
    let b = Graph::build(b, Role::SourceB);
    for (g, doc, label) in [(&a, docs[0], "A"), (&b, docs[1], "B")] {
        if g.locations.is_empty() {
            return Err(format!("source {label}: no inventory to compare"));
        }
        if let Some(problem) = g.problems.first() {
            return Err(format!("source {label}: {problem:?}"));
        }
        if let Some(problem) = doc.declaration_findings().first() {
            return Err(format!("source {label}: {} {problem:?}", problem.code()));
        }
    }
    let out = Graph::build(merged, Role::Merged);
    let mut sources = [&a, &b];
    sources.sort_by_key(|g| g.root.map(|n| &n.package));
    let roots: BTreeSet<_> = sources
        .iter()
        .filter_map(|g| g.root.map(|n| &n.package))
        .collect();
    if a.root.is_some() && b.root.is_some() && roots.len() != 2 {
        return Err("expected distinct source roots".into());
    }

    let mut findings: Vec<_> = out.problems.iter().cloned().map(Diagnostic::new).collect();
    findings.extend(
        merged
            .declaration_findings()
            .into_iter()
            .map(Diagnostic::new),
    );
    let mut mappings = match_inventory(&a, &b, &out);
    let aliases = crate::context::resolve(&mut mappings, docs, [&a, &b, &out], hints)?;
    for (i, m) in mappings.iter().enumerate() {
        let key = &m.sources[0].package;
        let f = match m.status {
            MatchStatus::Missing => Finding::Missing(key.clone()),
            MatchStatus::Ambiguous => Finding::Ambiguous {
                package: key.clone(),
                candidates: m.candidates.iter().map(|n| n.pointer.clone()).collect(),
            },
            _ => continue,
        };
        let mut d = Diagnostic::new(f);
        d.mapping = Some(i);
        d.reason = m.reason;
        findings.push(d);
    }
    // Keep the supplied documents and report candidate evidence unmodified.
    let aligned;
    let original = out;
    let projected;
    let (out, compared) = if aliases.is_empty() {
        (&original, merged)
    } else {
        aligned = merged.aligned(&aliases);
        projected = Graph::build(&aligned, Role::Merged);
        (&projected, &aligned)
    };
    let blocked =
        !out.problems.is_empty() || mappings.iter().any(|m| m.status == MatchStatus::Ambiguous);
    let mut scope = Scope::new(&mappings, out, compared);
    let mut skipped_links = out.unresolved.clone();
    let rows = compare_links(
        [&a, &b, out],
        &roots,
        &mut findings,
        &mut scope,
        &mut skipped_links,
    );
    let coverage = Coverage::summarize(&[&a, &b], out, &skipped_links, blocked);
    let relationships = (coverage.status != CoverageStatus::Withheld).then_some(rows);
    let mut modules: Vec<_> = sources
        .into_iter()
        .map(|g| {
            let mut module = check_module(g, out, &roots, &scope, &mut findings);
            // Projection is for comparison only. Show the actual output definition.
            if let Some(root) = &mut module.merged_root
                && aliases.contains_key(&root.pointer)
                && let Some(original) = merged
                    .occurrences()
                    .iter()
                    .find(|n| n.pointer == root.pointer)
            {
                *root = Location::new(Role::Merged, original);
            }
            module
        })
        .collect();
    let coordinate_changes = if original.problems.is_empty()
        && (modules.iter().any(|m| m.skipped_reason.is_some()) || !skipped_links.is_empty())
    {
        crate::provenance::supplement(
            sources,
            &original,
            &mut modules,
            &skipped_links,
            &mut findings,
        )
    } else {
        Vec::new()
    };
    crate::provenance::trace_origins(sources, &mut findings);
    Ok(Reconciliation {
        report_version: 5,
        coordinate_changes,
        verdict: Verdict::from_findings(findings.iter().map(|d| &d.finding)),
        edges_checked: coverage.status == CoverageStatus::Complete,
        coverage,
        skipped_links,
        mappings,
        relationships,
        modules,
        findings,
    })
}

fn match_inventory(a: &Graph, b: &Graph, out: &Graph) -> Vec<Mapping> {
    use MatchStatus::*;
    // Version disagreement rules out compatibility. Entries with missing versions
    // still need the broad search, including when only the output omitted it.
    #[derive(Default)]
    struct Bucket<'a> {
        all: Vec<&'a Package>,
        versions: BTreeMap<&'a str, Vec<&'a Package>>,
        unversioned: Vec<&'a Package>,
    }
    let mut pool = BTreeMap::<_, Bucket>::new();
    for &p in out.locations.keys() {
        let bucket = pool.entry((&p.kind, &p.name)).or_default();
        bucket.all.push(p);
        if let Some(v) = p.version.as_deref() {
            bucket.versions.entry(v).or_default().push(p);
        } else {
            bucket.unversioned.push(p);
        }
    }
    let expected: BTreeSet<_> = a
        .locations
        .keys()
        .chain(b.locations.keys())
        .copied()
        .collect();
    let mut mappings = vec![];
    for &key in &expected {
        let sources: Vec<_> = [a, b]
            .into_iter()
            .flat_map(|g| g.nodes(key).iter().map(move |n| Location::new(g.role, n)))
            .collect();
        let exact = out.nodes(key);
        let (known, unknown) = match (pool.get(&(&key.kind, &key.name)), key.version.as_deref()) {
            (None, _) => (&[][..], &[][..]),
            (Some(bucket), None) => (bucket.all.as_slice(), &[][..]),
            (Some(bucket), Some(version)) => (
                bucket.versions.get(version).map_or(&[][..], Vec::as_slice),
                bucket.unversioned.as_slice(),
            ),
        };
        let options = || known.iter().chain(unknown);
        let repeated =
            a.nodes(key).len() > 1 || b.nodes(key).len() > 1 || exact.len() > sources.len();
        let (status, reason) = if out.duplicate_keys.contains(key) {
            (Blocked, "An output occurrence uses a duplicated local ID.")
        } else if !exact.is_empty()
            && !repeated
            && key.identity_issue().is_none()
            && !options().any(|p| !expected.contains(*p) && key.compatible(p))
        {
            if sources.len() > 1 {
                (
                    Shared,
                    "Exact package key shared across inputs. Individual copies are not assigned.",
                )
            } else {
                (
                    Exact,
                    "One output occurrence has the same normalized package key.",
                )
            }
        } else if !options().any(|p| *p == key || key.compatible(p)) {
            (Missing, "No compatible output occurrence was found.")
        } else {
            (
                Ambiguous,
                key.identity_issue().unwrap_or(if repeated {
                    "Repeated occurrences prevent a unique assignment."
                } else {
                    "Partial evidence allows one or more unconfirmed candidates."
                }),
            )
        };
        let mut candidates: Vec<_> = if status == Ambiguous {
            options()
                .filter(|p| **p == key || key.compatible(p))
                .flat_map(|p| out.nodes(p))
                .collect()
        } else {
            exact.iter().collect()
        };
        candidates.sort_by_key(|n| &n.pointer);
        let candidates: Vec<_> = candidates
            .into_iter()
            .map(|n| Location::new(Role::Merged, n))
            .collect();
        mappings.push(Mapping {
            selected: None,
            evidence: vec![],
            status,
            reason,
            sources,
            candidates,
        });
    }
    mappings
}

fn compare_links<'d>(
    [a, b, out]: [&Graph<'d>; 3],
    roots: &BTreeSet<&Package>,
    findings: &mut Vec<Diagnostic>,
    scope: &mut Scope<'d>,
    skipped: &mut Vec<SkippedLink>,
) -> Vec<Relationship> {
    use Change::*;
    let product = out
        .root
        .map(|n| &n.package)
        .filter(|p| a.nodes(p).is_empty() && b.nodes(p).is_empty());
    let mut rows = BTreeMap::new();
    for hop in a.hops.iter().chain(&b.hops).chain(&out.hops) {
        if let Some(reason) = scope.exclude(hop) {
            skipped.push(hop.skipped(reason));
            continue;
        }
        let key = (hop.relation, &hop.from.package, &hop.to.package);
        let row = rows.entry(key).or_insert_with(|| Relationship {
            change: Preserved,
            before: vec![],
            after: vec![],
        });
        if hop.role == Role::Merged {
            row.after.push(hop.link());
        } else {
            row.before.push(hop.link());
        }
    }
    #[derive(Default)]
    struct Changes<'a> {
        lost: Vec<(&'a Package, &'a Relationship)>,
        added: Vec<(&'a Package, &'a Relationship)>,
    }
    let mut changes: BTreeMap<_, Changes> = BTreeMap::new();
    for (&(relation, from, to), row) in &mut rows {
        row.change = if row.after.is_empty() {
            Lost
        } else if !row.before.is_empty() {
            Preserved
        } else if relation == Relation::DependsOn
            && (Some(from) == product || roots.contains(from))
            && roots.contains(to)
            && from != to
        {
            Exempt
        } else {
            Added
        };
        if matches!(row.change, Preserved | Exempt) {
            continue;
        }
        if relation == Relation::Provides {
            let mut d = Diagnostic::new(Finding::ProvidesChanged {
                from: from.clone(),
                to: to.clone(),
                added: row.change == Added,
            });
            d.before = row.before.clone();
            d.after = row.after.clone();
            findings.push(d);
        } else {
            scope.unsafe_paths.insert(from);
            let delta = changes.entry(from).or_default();
            if row.change == Lost {
                delta.lost.push((to, row));
            } else {
                delta.added.push((to, row));
            }
        }
    }
    for (from, delta) in changes {
        if let ([(old, lost)], [(new, added)]) = (delta.lost.as_slice(), delta.added.as_slice())
            && !scope.incomplete.contains(from)
        {
            let mut d = Diagnostic::new(Finding::Redirected {
                from: from.clone(),
                expected: (*old).clone(),
                actual: (*new).clone(),
            });
            d.before = lost.before.clone();
            d.after = added.after.clone();
            findings.push(d);
        } else {
            for (to, row) in delta.lost.into_iter().chain(delta.added) {
                let mut d = Diagnostic::new(if row.change == Lost {
                    Finding::Lost {
                        from: from.clone(),
                        to: to.clone(),
                    }
                } else {
                    Finding::Added {
                        from: from.clone(),
                        to: to.clone(),
                    }
                });
                d.before = row.before.clone();
                d.after = row.after.clone();
                findings.push(d);
            }
        }
    }
    rows.into_values().collect()
}

fn check_module(
    g: &Graph,
    out: &Graph,
    roots: &BTreeSet<&Package>,
    scope: &Scope,
    findings: &mut Vec<Diagnostic>,
) -> ModuleCheck {
    let mut result = ModuleCheck {
        document: g.role,
        source_root: g.root.map(|n| Location::new(g.role, n)),
        merged_root: None,
        skipped_reason: None,
        reachable_before: None,
        reachable_after: None,
        provenance: None,
    };
    let Some(root) = g.root else {
        result.skipped_reason = Some("No source metadata component.");
        return result;
    };
    if scope.unsafe_node(&root.package) {
        result.skipped_reason = Some("The root has unresolved identity or changed dependencies.");
        return result;
    }
    let [mapped] = out.nodes(&root.package) else {
        result.skipped_reason = Some("The module root has no unique output occurrence.");
        return result;
    };
    result.merged_root = Some(Location::new(Role::Merged, mapped));
    let (Some(start), Some(end)) = (root.bom_ref.as_deref(), mapped.bom_ref.as_deref()) else {
        result.skipped_reason = Some("A module root has no bom-ref.");
        return result;
    };
    let before = g.paths(start, roots);
    let after = out.paths(end, roots);
    if before
        .destinations
        .keys()
        .chain(after.destinations.keys())
        .any(|p| scope.unsafe_node(p))
    {
        result.skipped_reason =
            Some("This module reaches an unresolved or changed dependency neighborhood.");
        return result;
    }
    result.reachable_before = Some(before.destinations.len());
    result.reachable_after = Some(after.destinations.len());
    for &to in after
        .destinations
        .keys()
        .filter(|p| !before.destinations.contains_key(*p))
    {
        let mut d = Diagnostic::new(Finding::NewReach {
            root: root.package.clone(),
            to: to.clone(),
        });
        d.module = Some(g.role);
        d.after = after.witness(to);
        findings.push(d);
    }
    for &to in before
        .destinations
        .keys()
        .filter(|p| !after.destinations.contains_key(*p))
    {
        let mut d = Diagnostic::new(Finding::LostReach {
            root: root.package.clone(),
            to: to.clone(),
        });
        d.module = Some(g.role);
        d.before = before.witness(to);
        findings.push(d);
    }
    result
}
