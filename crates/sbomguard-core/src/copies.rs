//! Proof for indistinguishable Python declarations. A permutation of the
//! copies must leave every local relation intact. No copy is selected.
use crate::{Document, Occurrence, Package, report::Relation};
use packageurl::PackageUrl;
use std::{collections::BTreeMap, str::FromStr};

pub(crate) fn python(p: &Package) -> bool {
    p.kind == "library"
        && p.consistent_coordinate()
        && p.purl
            .as_deref()
            .and_then(|url| PackageUrl::from_str(url).ok())
            .is_some_and(|url| url.ty() == "pypi" && url.version().is_some())
}

#[derive(Default, PartialEq, Eq)]
struct Shape<'a> {
    fields: Option<(bool, bool)>,
    incoming: Vec<(Relation, &'a str)>,
    outgoing: Vec<(Relation, &'a str)>,
}

#[derive(PartialEq, Eq)]
pub(crate) struct CopyEvidence<'a> {
    raw_purl: Option<&'a str>,
    version: Option<&'a str>,
    fields: Option<(bool, bool)>,
}

/// Return a declaration witness only when every member can replace every
/// other member. Local IDs are used solely inside this document.
pub(crate) fn interchangeable<'a>(
    doc: &'a Document,
    nodes: &[&'a Occurrence],
) -> Option<CopyEvidence<'a>> {
    let first = *nodes.first()?;
    if nodes.len() < 2 || !python(&first.package) {
        return None;
    }
    let mut copies = BTreeMap::new();
    for n in nodes {
        if n.pointer == "/metadata/component"
            || n.parent != first.parent
            || n.raw_purl != first.raw_purl
            || n.declared_version != first.declared_version
            || copies
                .insert(n.bom_ref.as_deref()?, Shape::default())
                .is_some()
        {
            return None;
        }
    }
    for row in doc.dependencies()? {
        let from = row.source.id.as_str();
        let member = copies.contains_key(from);
        if let Some(s) = copies.get_mut(from)
            && s.fields
                .replace((row.depends_on.is_some(), row.provides.is_some()))
                .is_some()
        {
            return None;
        }
        for (rel, targets) in [
            (Relation::DependsOn, &row.depends_on),
            (Relation::Provides, &row.provides),
        ] {
            for target in targets.iter().flatten() {
                let to = target.id.as_str();
                if let Some(s) = copies.get_mut(to) {
                    if member {
                        return None;
                    }
                    s.incoming.push((rel, from));
                } else if let Some(s) = copies.get_mut(from) {
                    s.outgoing.push((rel, to));
                }
            }
        }
    }
    for shape in copies.values_mut() {
        shape.incoming.sort_unstable();
        shape.outgoing.sort_unstable();
        if shape.incoming.windows(2).any(|w| w[0] == w[1])
            || shape.outgoing.windows(2).any(|w| w[0] == w[1])
        {
            return None;
        }
    }
    let mut shapes = copies.values();
    let shape = shapes.next()?;
    if shape.incoming.is_empty() && shape.outgoing.is_empty() {
        return None;
    }
    shapes.all(|s| s == shape).then_some(CopyEvidence {
        raw_purl: first.raw_purl.as_deref(),
        version: first.declared_version.as_deref(),
        fields: shape.fields,
    })
}
