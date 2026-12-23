//! Exit policies never change component assignments, findings or verdicts.
use crate::{Document, Finding, Package, Reconciliation, Reference, Resolution, Verdict};
use serde::Serialize;
use std::collections::BTreeMap;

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
            Verdict::Review
                if report.mappings.iter().any(|m| {
                    m.sources.len() != 1 || m.candidates.len() != 1 || m.selected.is_some()
                }) =>
            {
                (
                    1,
                    "Repeated, competing or selected candidates prevent a unique declaration check.",
                )
            }
            Verdict::Review => match preserved(docs, self == Self::StrictAssembly) {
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

#[derive(PartialEq, Eq)]
struct Row<'a> {
    depends_on: Option<Vec<&'a Package>>,
    provides: Option<Vec<&'a Package>>,
}

// Exact, unique package keys permit a direct graph comparison without
// choosing among builds. Keep omitted lists distinct from empty lists.
#[derive(Default, PartialEq, Eq)]
struct Projection<'a> {
    nodes: BTreeMap<&'a Package, (Option<&'a str>, Option<&'a str>)>,
    rows: BTreeMap<&'a Package, Row<'a>>,
}

impl<'a> Projection<'a> {
    fn add(&mut self, doc: &'a Document, wrapper: bool) -> Check<()> {
        for n in doc.occurrences() {
            if (!wrapper && n.parent.is_some())
                || n.bom_ref.is_none()
                || (n.package.contradiction().is_some() && !n.package.consistent_coordinate())
            {
                return Err(
                    "The proof requires flat, referenced components with consistent declarations.",
                );
            }
            let raw = (n.raw_purl.as_deref(), n.declared_version.as_deref());
            if self.nodes.insert(&n.package, raw).is_some() {
                return Err("A package key occurs more than once.");
            }
        }
        let key = |r: &Reference| match doc.resolve(&r.id) {
            Resolution::Unique(n) => Ok(&n.package),
            _ => Err("A dependency endpoint cannot be resolved uniquely."),
        };
        let targets = |list: &Option<Vec<Reference>>| -> Check<Option<Vec<&'a Package>>> {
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
            if self.rows.insert(key(&r.source)?, row).is_some() {
                return Err("Multiple declarations for one source prevent a unique comparison.");
            }
        }
        Ok(())
    }
}

fn preserved([a, b, merged]: [&Document; 3], assembly: bool) -> Check<&'static str> {
    let (Some(x), Some(y)) = (a.root(), b.root()) else {
        return Err("Both source inventories need a metadata root.");
    };
    let mut expected = Projection::default();
    expected.add(a, false)?;
    expected.add(b, false)?;
    let wrapper = merged
        .root()
        .filter(|n| n.package != x.package && n.package != y.package);
    let mut actual = Projection::default();
    actual.add(merged, wrapper.is_some())?;
    if let Some(root) = wrapper {
        let p = &root.package;
        if p.kind != "application"
            || p.version.is_none()
            || p.purl.is_some()
            || p.cpe.is_some()
            || p.group.is_some()
            || !p.hashes.is_empty()
            || expected.nodes.keys().any(|n| n.name == p.name)
        {
            return Err("The extra metadata component is not a distinct assembly wrapper.");
        }
        let mut roots = vec![&x.package, &y.package];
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
        match actual.rows.remove(p) {
            Some(Row {
                depends_on: Some(v),
                provides: None,
            }) if v == roots => {}
            None if contains_roots => {}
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
        actual.nodes.remove(p);
        if assembly {
            // Do not ignore missing nonempty lists, provides fields, new rows,
            // changed targets or links to the wrapper itself.
            expected.rows.retain(|key, original| {
                if original.provides.is_none()
                    && original.depends_on.as_ref().is_some_and(Vec::is_empty)
                {
                    match actual.rows.get(key) {
                        None => return false,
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
