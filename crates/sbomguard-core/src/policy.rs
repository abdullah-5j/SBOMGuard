//! Exit policies never change component assignments, findings or verdicts.
use crate::{
    Document, Finding, Occurrence, Package, Reconciliation, Reference, Resolution, Verdict,
    report::MatchStatus,
};
use packageurl::PackageUrl;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    str::FromStr,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Policy {
    Default,
    Strict,
    StrictGraph,
    StrictAssembly,
}

#[derive(Debug, Serialize)]
pub struct Decision {
    pub policy: Policy,
    pub exit_code: u8,
    pub reason: &'static str,
}

impl Policy {
    /// For graph-only CI, an unresolved identity is nonblocking only if the
    /// entire supported declaration graph can independently be proven equal.
    pub fn decide(self, report: &Reconciliation, docs: [&Document; 3]) -> Decision {
        let (exit_code, reason) = match report.verdict {
            Verdict::Pass => (0, "No discrepancy was reported."),
            Verdict::Inconsistent => (1, "The merge has an inconsistency."),
            Verdict::Review if self == Self::Default => (0, "Default policy allows review."),
            Verdict::Review if self == Self::Strict => {
                (1, "Strict policy treats review as a failing check.")
            }
            Verdict::Review
                if !report.coordinate_changes.is_empty()
                    || report
                        .findings
                        .iter()
                        .any(|d| !matches!(d.finding, Finding::Ambiguous { .. })) =>
            {
                (
                    1,
                    "A change or a finding beyond identity review requires attention.",
                )
            }
            Verdict::Review => match preserved(report, docs, self == Self::StrictAssembly) {
                Ok(reason) => (0, reason),
                Err(reason) => (1, reason),
            },
        };
        Decision {
            policy: self,
            exit_code,
            reason,
        }
    }
}

type Check<T> = Result<T, &'static str>;

// Never infer which copy is which from the links being checked. A path
// distinguishes declarations within one input only, never builds or owners.
type Key<'a> = (&'a Package, Option<&'a str>);

fn repeated_packages(report: &Reconciliation) -> Check<BTreeSet<&Package>> {
    let mut repeated = BTreeSet::new();
    for m in &report.mappings {
        if let ([source], [candidate]) = (m.sources.as_slice(), m.candidates.as_slice()) {
            if m.status != MatchStatus::Supplied
                && (m.selected.is_none()
                    || (m.status == MatchStatus::Contextual
                        && source.package == candidate.package
                        && m.selected.as_ref() == Some(&candidate.pointer)))
            {
                continue;
            }
            return Err("A selected assignment cannot independently establish graph equality.");
        }
        let Some(first) = m.sources.first() else {
            return Err("Missing source occurrence.");
        };
        let p = &first.package;
        if m.status != MatchStatus::Ambiguous
            || m.selected.is_some()
            || m.sources.len() != m.candidates.len()
            || m.sources
                .iter()
                .any(|s| s.document != first.document || s.package != *p)
            || m.candidates.iter().any(|c| c.package != *p)
            || p.kind != "library"
            || !p
                .purl
                .as_deref()
                .and_then(|url| PackageUrl::from_str(url).ok())
                .is_some_and(|url| matches!(url.ty(), "npm" | "pypi") && url.version().is_some())
        {
            return Err(
                "Competing, shared or unmatched copies prevent a unique declaration check.",
            );
        }
        repeated.insert(p);
    }
    Ok(repeated)
}

// Compare exact relative strings, including aliases and workspace prefixes.
// These are untrusted declarations. Never resolve them on the local filesystem.
fn installation_path(s: &str) -> bool {
    if s.contains(['\\', ':'])
        || s.chars().any(|c| c.is_control() || c.is_whitespace())
        || s.split('/').any(|part| matches!(part, "" | "." | ".."))
    {
        return false;
    }
    let mut parts = s.split('/').skip_while(|p| *p != "node_modules").peekable();
    while parts.next() == Some("node_modules") {
        if parts
            .peek()
            .is_some_and(|p| p.starts_with('@') && p.len() > 1)
        {
            parts.next();
        }
        let Some(name) = parts.next() else {
            return false;
        };
        if name.starts_with('@') || name == "node_modules" {
            return false;
        }
        if parts.peek().is_none() {
            return true;
        }
    }
    false
}

#[derive(PartialEq, Eq)]
struct Row<'a> {
    depends_on: Option<Vec<Key<'a>>>,
    provides: Option<Vec<Key<'a>>>,
}

// Local declaration keys allow direct comparison without choosing builds.
// Keep omitted lists distinct from empty lists until the assembly check.
#[derive(Default, PartialEq, Eq)]
struct Projection<'a> {
    nodes: BTreeMap<Key<'a>, (Option<&'a str>, Option<&'a str>)>,
    rows: BTreeMap<Key<'a>, Row<'a>>,
    python_counts: BTreeMap<&'a Package, usize>,
}

impl<'a> Projection<'a> {
    fn add(
        &mut self,
        doc: &'a Document,
        wrapper: bool,
        repeated: &BTreeSet<&Package>,
        detached: bool,
    ) -> Check<()> {
        // A Python group is projected as one key with a separate count.
        // All copies have identical local rows and incoming endpoints.
        let mut python = BTreeMap::<&Package, Vec<&Occurrence>>::new();
        if !repeated.is_empty() {
            for n in doc.occurrences() {
                if repeated.contains(&n.package) && crate::copies::python(&n.package) {
                    python.entry(&n.package).or_default().push(n);
                }
            }
        }
        for (&p, nodes) in &python {
            if crate::copies::interchangeable(doc, nodes).is_none()
                || self.python_counts.insert(p, nodes.len()).is_some()
            {
                return Err(
                    "Repeated Python declarations are not interchangeable within one source.",
                );
            }
        }
        let mut used = BTreeSet::new();
        let mut collisions = BTreeSet::new();
        if !repeated.is_empty() {
            for path in doc.npm_installations.values() {
                if !used.insert(path) {
                    collisions.insert(path);
                }
            }
        }
        let occurrence = |n: &'a Occurrence| -> Check<Key<'a>> {
            let path = if repeated.contains(&n.package) && !python.contains_key(&n.package) {
                let path = doc
                    .npm_installations
                    .get(&n.pointer)
                    .filter(|path| {
                        n.pointer != "/metadata/component"
                            && !collisions.contains(*path)
                            && installation_path(path)
                    })
                    .ok_or("Repeated npm copies need distinct relative installation paths.")?;
                Some(path.as_str())
            } else {
                None
            };
            Ok((&n.package, path))
        };
        for n in doc.occurrences() {
            if detached && n.pointer == "/metadata/component" {
                continue;
            }
            if ((!wrapper || detached) && n.parent.is_some())
                || n.bom_ref.is_none()
                || (n.package.contradiction().is_some() && !n.package.consistent_coordinate())
            {
                return Err(
                    "The proof requires flat, referenced components with consistent declarations.",
                );
            }
            let raw = (n.raw_purl.as_deref(), n.declared_version.as_deref());
            if self.nodes.insert(occurrence(n)?, raw).is_some() && !python.contains_key(&n.package)
            {
                return Err("A package key occurs more than once.");
            }
        }
        let key = |r: &Reference| match doc.resolve(&r.id) {
            Resolution::Unique(n) => occurrence(n),
            _ => Err("A dependency endpoint cannot be resolved uniquely."),
        };
        let targets = |list: &Option<Vec<Reference>>| -> Check<Option<Vec<Key<'a>>>> {
            let Some(list) = list else { return Ok(None) };
            let mut values = list.iter().map(key).collect::<Check<Vec<_>>>()?;
            values.sort_unstable();
            Ok(Some(values))
        };
        let rows = doc
            .dependencies()
            .ok_or("Dependency declarations are missing.")?;
        if !rows
            .iter()
            .any(|r| r.depends_on.as_ref().is_some_and(|v| !v.is_empty()))
        {
            return Err("Every document must declare at least one dependency link.");
        }
        for r in rows {
            let row = Row {
                depends_on: targets(&r.depends_on)?,
                provides: targets(&r.provides)?,
            };
            let source = key(&r.source)?;
            if self.rows.insert(source, row).is_some() && !python.contains_key(source.0) {
                return Err("Multiple declarations for one source prevent a unique comparison.");
            }
        }
        Ok(())
    }
}

fn preserved(
    report: &Reconciliation,
    [a, b, merged]: [&Document; 3],
    assembly: bool,
) -> Check<&'static str> {
    let repeated = repeated_packages(report)?;
    let (Some(x), Some(y)) = (a.root(), b.root()) else {
        return Err("Both source inventories need a metadata root.");
    };
    let mut expected = Projection::default();
    expected.add(a, false, &repeated, false)?;
    expected.add(b, false, &repeated, false)?;
    let wrapper = merged
        .root()
        .filter(|n| n.package != x.package && n.package != y.package);
    let mut actual = Projection::default();
    // A flat merger may add an unreferenced metadata application. Only
    // assembly mode may ignore it. Every original row must still exist.
    let detached = assembly && wrapper.is_some_and(|n| n.bom_ref.is_none());
    actual.add(merged, wrapper.is_some(), &repeated, detached)?;
    if let Some(root) = wrapper {
        let p = &root.package;
        if p.kind != "application"
            || p.version.is_none()
            || p.purl.is_some()
            || p.cpe.is_some()
            || p.group.is_some()
            || !p.hashes.is_empty()
            || expected.nodes.keys().any(|(n, _)| n.name == p.name)
        {
            return Err("The extra metadata component is not a distinct assembly wrapper.");
        }
        let mut roots = [&x.package, &y.package];
        roots.sort_unstable();
        let children: Vec<_> = merged
            .occurrences()
            .iter()
            .filter(|n| n.parent.as_deref() == Some(root.pointer.as_str()))
            .map(|n| &n.package)
            .collect();
        let contains_roots = children.len() == 2 && roots.iter().all(|r| children.contains(r));
        if !children.is_empty() && !contains_roots {
            return Err("Unexpected children of the assembly wrapper.");
        }
        match actual.rows.remove(&(p, None)) {
            Some(Row {
                depends_on: Some(v),
                provides: None,
            }) if v == [(roots[0], None), (roots[1], None)] => {}
            None if contains_roots => {}
            None if detached && children.is_empty() => {}
            _ => return Err("The wrapper must contain or link exactly the two original roots."),
        }
        // Nesting may place a source component under its own root only.
        let parents: BTreeMap<_, _> = merged
            .occurrences()
            .iter()
            .filter(|n| roots.contains(&&n.package))
            .map(|n| (n.pointer.as_str(), &n.package))
            .collect();
        let owners: BTreeMap<_, _> = [(a, &x.package), (b, &y.package)]
            .into_iter()
            .flat_map(|(doc, owner)| doc.occurrences().iter().map(move |n| (&n.package, owner)))
            .collect();
        for n in merged.occurrences() {
            if let Some(parent) = n.parent.as_deref()
                && parent != root.pointer
                && (roots.contains(&&n.package)
                    || !parents.contains_key(parent)
                    || parents.get(parent) != owners.get(&n.package))
            {
                return Err("An assembly component is outside its source root.");
            }
        }
        actual.nodes.remove(&(p, None));
        if assembly {
            // Do not ignore missing nonempty lists, provides fields, new rows,
            // changed targets or links to the wrapper itself.
            expected.rows.retain(|key, original| {
                if original.provides.is_none()
                    && original.depends_on.as_ref().is_some_and(Vec::is_empty)
                {
                    match actual.rows.get(key) {
                        None if !detached => return false,
                        Some(row) if row.depends_on.is_none() && row.provides.is_none() => {
                            original.depends_on = None
                        }
                        _ => {}
                    }
                }
                true
            });
        }
    }
    if expected != actual {
        return Err("Component or relationship declarations differ from the source union.");
    }
    if detached {
        return Ok(
            "Verified both source inventories and all rows under unreferenced flat assembly metadata. Empty leaf fields may be omitted. Build identity remains under review.",
        );
    }
    if !expected.python_counts.is_empty() {
        return Ok(
            "Verified interchangeable Python declarations, copy counts and links under this policy. Build identity remains under review.",
        );
    }
    if !repeated.is_empty() {
        return Ok(if wrapper.is_some() && assembly {
            "Verified the two-root assembly using distinct npm installation paths. Empty leaf declarations may be omitted. Build identity remains under review."
        } else {
            "Verified the declared graph using distinct npm installation paths. Build identity remains under review."
        });
    }
    Ok(match (wrapper, assembly) {
        (Some(_), true) => {
            "Verified two-root wrapper and preserved links. Empty leaf declarations may be omitted. Build identity remains under review."
        }
        (Some(_), false) => {
            "Verified two-root wrapper and exact source declarations. Build identity remains under review."
        }
        _ => "The declared graph is preserved. Build identity remains under review.",
    })
}
