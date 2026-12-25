//! Supplemental evidence about declared routes. No package assignments are made here.
use crate::{
    Finding, Occurrence, Package,
    graph::{Graph, Hop, Paths},
    report::*,
};
use std::collections::{BTreeMap, BTreeSet};

fn coordinate(p: &Package) -> Option<&str> {
    if !p.consistent_coordinate() {
        return None;
    }
    p.purl.as_deref()
}

// A valid source coordinate is eligible if it survives the merge, or every
// source occurrence with this URL independently failed inventory matching.
// Missing metadata or conflicting claims cannot establish disappearance.
struct Coordinates<'a> {
    common: BTreeSet<&'a str>,
    absent: BTreeSet<&'a str>,
}

fn comparable<'a>(
    sources: [&Graph<'a>; 2],
    out: &Graph<'a>,
    findings: &[Diagnostic],
) -> Coordinates<'a> {
    let missing: BTreeSet<_> = findings
        .iter()
        .filter_map(|d| match &d.finding {
            Finding::Missing(p) => Some(p),
            _ => None,
        })
        .collect();
    let present: BTreeSet<_> = out
        .locations
        .keys()
        .filter_map(|p| p.purl.as_deref())
        .collect();
    // A same-name declaration with stripped or contradictory metadata can
    // explain an apparent disappearance even when compatibility failed.
    let incomplete: BTreeSet<_> = out
        .locations
        .keys()
        .filter(|p| coordinate(p).is_none())
        .map(|p| (&p.kind, &p.name))
        .collect();
    let mut common = BTreeSet::new();
    let mut absent = BTreeSet::new();
    let mut uncertain = BTreeSet::new();
    for &p in sources.iter().flat_map(|g| g.locations.keys()) {
        let Some(url) = p.purl.as_deref() else {
            continue;
        };
        if present.contains(url) {
            common.insert(url);
        } else if missing.contains(p) && !incomplete.contains(&(&p.kind, &p.name)) {
            absent.insert(url);
        } else {
            uncertain.insert(url);
        }
    }
    for graph in [sources[0], sources[1], out] {
        for &p in graph.locations.keys() {
            if let Some(url) = p.purl.as_deref()
                && coordinate(p).is_none()
            {
                uncertain.insert(url);
            }
        }
    }
    common.retain(|url| !uncertain.contains(url));
    absent.retain(|url| !uncertain.contains(url));
    Coordinates { common, absent }
}

// No local ID, array position or neighborhood may break a tie. Only a
// previously absent version may be filled in, with every other field retained.
fn anchor<'a>(source: &Graph, other: &Graph, out: &Graph<'a>) -> Option<&'a Occurrence> {
    let root = source.root?;
    let key = &root.package;
    root.bom_ref.as_ref()?;
    if key.contradiction().is_some()
        || source.nodes(key).len() != 1
        || !other.nodes(key).is_empty()
        || [source, other]
            .iter()
            .any(|g| g.locations.keys().any(|&p| p != key && p.compatible(key)))
    {
        return None;
    }
    let mut options = out.locations.iter().filter(|(p, _)| p.compatible(key));
    let (&candidate, nodes) = options.next()?;
    let [matched] = nodes.as_slice() else {
        return None;
    };
    matched.bom_ref.as_ref()?;
    if options.next().is_some() || candidate.contradiction().is_some() {
        return None;
    }
    if candidate != key {
        if key.version.is_some() || candidate.version.is_none() {
            return None;
        }
        let mut enriched = key.clone();
        enriched.version.clone_from(&candidate.version);
        enriched.normalize("root").ok()?;
        if &enriched != candidate {
            return None;
        }
    }
    Some(*matched)
}

// A version addition alone is insufficient. Require a unique retained
// descendant or independent evidence from the entire isolated inventory.
// This supports a declaration boundary only, never a build assignment.
enum AnchorEvidence {
    Exact,
    Enriched(String),
    Isolated(usize),
}

// A file root can have no declared edges even though its inventory contains
// an internal dependency graph. Preserve all original occurrences and links,
// apart from the root's version and its new outgoing dependsOn declarations.
// No component assignments are made, including for repeated peer builds.
fn isolated_support(
    source: &Graph,
    peer: &Graph,
    out: &Graph,
    matched: &Occurrence,
    boundary: &Occurrence,
) -> Option<AnchorEvidence> {
    let root = source.root?;
    if root.package.kind != "file"
        || peer.root?.package != boundary.package
        || source
            .hops
            .iter()
            .any(|h| h.from.pointer == root.pointer || h.to.pointer == root.pointer)
    {
        return None;
    }
    let peer_urls: BTreeSet<_> = peer
        .locations
        .keys()
        .filter_map(|p| p.purl.as_deref())
        .collect();
    let mut owned = BTreeSet::new();
    for (&p, nodes) in &source.locations {
        if *p == root.package {
            continue;
        }
        let url = coordinate(p)?;
        let after = out.nodes(p);
        if peer_urls.contains(url) || !owned.insert(url) || after.len() != nodes.len() {
            return None;
        }
        if nodes.len() > 1 {
            let a = crate::copies::interchangeable(source.document, nodes)?;
            let b = crate::copies::interchangeable(out.document, after)?;
            if a != b || nodes[0].parent.is_some() || after[0].parent.is_some() {
                return None;
            }
        }
    }
    if !source
        .hops
        .iter()
        .any(|h| h.relation == Relation::DependsOn && h.from.package != h.to.package)
    {
        return None;
    }
    let mut inventory = BTreeMap::new();
    for g in [source, peer] {
        for (&p, nodes) in &g.locations {
            let key = if p == &root.package {
                &matched.package
            } else {
                p
            };
            *inventory.entry(key).or_insert(0usize) += nodes.len();
        }
    }
    if out.locations.len() != inventory.len()
        || inventory.iter().any(|(p, n)| out.nodes(p).len() != *n)
    {
        return None;
    }
    let mut links = BTreeMap::new();
    for h in source.hops.iter().chain(&peer.hops) {
        *links
            .entry((h.relation, &h.from.package, &h.to.package))
            .or_insert(0usize) += 1;
    }
    let peer_paths = peer.bounded_paths(peer.root?.bom_ref.as_deref()?, None);
    let mut added = false;
    for h in &out.hops {
        if h.from.pointer == matched.pointer {
            if h.relation != Relation::DependsOn
                || !peer_paths.destinations.contains_key(&h.to.package)
                || !peer_urls.contains(coordinate(&h.to.package)?)
            {
                return None;
            }
            added = true;
        } else {
            let count = links.get_mut(&(h.relation, &h.from.package, &h.to.package))?;
            *count = count.checked_sub(1)?;
        }
    }
    (added && links.values().all(|n| *n == 0)).then_some(AnchorEvidence::Isolated(owned.len()))
}

fn support(
    source: &Graph,
    peer: &Graph,
    out: &Graph,
    matched: &Occurrence,
    boundary: &Occurrence,
) -> Option<AnchorEvidence> {
    let root = source.root?;
    if root.package == matched.package {
        return Some(AnchorEvidence::Exact);
    }
    let before = source.bounded_paths(root.bom_ref.as_deref()?, None);
    if before.discovery.is_empty() {
        return isolated_support(source, peer, out, matched, boundary);
    }
    let after = out.bounded_paths(matched.bom_ref.as_deref()?, boundary.bom_ref.as_deref());
    let peer_urls: BTreeSet<_> = peer
        .locations
        .keys()
        .filter_map(|p| p.purl.as_deref())
        .collect();
    let mut seen = BTreeSet::new();
    let mut repeated = BTreeSet::new();
    for g in [source, out] {
        seen.clear();
        for (p, nodes) in &g.locations {
            if let Some(url) = p.purl.as_deref()
                && (nodes.len() != 1 || !seen.insert(url))
            {
                repeated.insert(url);
            }
        }
    }
    before.destinations.keys().find_map(|&p| {
        let url = coordinate(p)?;
        (after.destinations.contains_key(p) && !peer_urls.contains(url) && !repeated.contains(url))
            .then(|| AnchorEvidence::Enriched(url.to_owned()))
    })
}

fn destinations<'a>(paths: &Paths<'a>) -> BTreeMap<&'a str, &'a Package> {
    let mut result = BTreeMap::new();
    for &package in &paths.discovery {
        if let Some(url) = coordinate(package) {
            result.entry(url).or_insert(package);
        }
    }
    result
}

fn routes(
    source: &Graph,
    out: &Graph,
    (matched, evidence): (&Occurrence, AnchorEvidence),
    boundary: &Occurrence,
    comparable: &Coordinates,
    module: &mut ModuleCheck,
    findings: &mut Vec<Diagnostic>,
) {
    if module.skipped_reason.is_none() {
        return; // Do not double count the existing full comparison.
    }
    let Some(root) = source.root else { return };
    let (Some(start), Some(end), Some(stop)) = (
        root.bom_ref.as_deref(),
        matched.bom_ref.as_deref(),
        boundary.bom_ref.as_deref(),
    ) else {
        return;
    };
    // Walk local occurrences, including unresolved file/build identities. A
    // local hop is valid independently of any cross-document assignment.
    let before = source.bounded_paths(start, None);
    let after = out.bounded_paths(end, Some(stop));
    let mut old = destinations(&before);
    let mut new = destinations(&after);
    old.retain(|url, _| comparable.common.contains(url) || comparable.absent.contains(url));
    new.retain(|url, _| comparable.common.contains(url));
    if old.is_empty() && new.is_empty() {
        return;
    }
    module.provenance = Some(ProvenanceCheck {
        merged_anchor: Location::new(Role::Merged, matched),
        isolated_inventory: match &evidence {
            AnchorEvidence::Isolated(n) => Some(*n),
            _ => None,
        },
        version_support: match evidence {
            AnchorEvidence::Exact | AnchorEvidence::Isolated(_) => None,
            AnchorEvidence::Enriched(url) => Some(url),
        },
        boundary: boundary.pointer.clone(),
        versioned_before: old.len(),
        versioned_after: new.len(),
    });
    for (first, second, paths, gain) in [(&new, &old, &after, true), (&old, &new, &before, false)] {
        for (&url, &to) in first {
            if second.contains_key(url) {
                continue;
            }
            let mut d = Diagnostic::new(if gain {
                Finding::NewReach {
                    root: root.package.clone(),
                    to: to.clone(),
                }
            } else {
                Finding::LostReach {
                    root: root.package.clone(),
                    to: to.clone(),
                }
            });
            d.module = Some(source.role);
            d.confidence = Confidence::Inferred;
            if gain {
                d.reason =
                    "Only the merged root reaches this versioned PURL within the module boundary.";
                d.after = paths.witness(to);
            } else {
                d.reason = if comparable.absent.contains(url) {
                    "The source reached this PURL. It is absent from the merged inventory and has no compatible occurrence."
                } else {
                    "Only the source root reaches this versioned PURL within the module boundary."
                };
                d.before = paths.witness(to);
            }
            findings.push(d);
        }
    }
}

type Edges<'a> = BTreeMap<(&'a str, &'a str), Hop<'a>>;

fn edges<'a>(graphs: &[&Graph<'a>]) -> Edges<'a> {
    let mut index = BTreeMap::new();
    for hop in graphs.iter().flat_map(|g| &g.hops) {
        if hop.relation == Relation::DependsOn
            && let (Some(from), Some(to)) =
                (coordinate(&hop.from.package), coordinate(&hop.to.package))
        {
            index.entry((from, to)).or_insert(*hop);
        }
    }
    index
}

// Compare coordinate pairs as sets. In particular, a redirect between builds
// sharing a PURL must never be reported as a coordinate gain or loss.
fn skipped_changes(
    sources: [&Graph; 2],
    out: &Graph,
    comparable: &BTreeSet<&str>,
    skipped: &[SkippedLink],
) -> Vec<CoordinateChange> {
    let skipped: BTreeSet<_> = skipped
        .iter()
        .filter(|s| s.relation == Relation::DependsOn)
        .map(|s| (s.document, s.to.pointer.as_str()))
        .collect();
    if skipped.is_empty() {
        return vec![];
    }
    let roots: BTreeSet<_> = sources
        .iter()
        .filter_map(|g| coordinate(&g.root?.package))
        .collect();
    let before = edges(&sources);
    let after = edges(&[out]);
    let mut changes = vec![];
    for (left, right, change) in [
        (&before, &after, Change::Lost),
        (&after, &before, Change::Added),
    ] {
        for (&(from, to), hop) in left {
            if !comparable.contains(from)
                || !comparable.contains(to)
                || right.contains_key(&(from, to))
                || !skipped.contains(&(hop.role, hop.target_pointer()))
                || (change == Change::Added
                    && roots.contains(from)
                    && roots.contains(to)
                    && from != to)
            {
                continue;
            }
            changes.push(CoordinateChange {
                from_purl: from.into(),
                to_purl: to.into(),
                change,
                witness: hop.link(),
            });
        }
    }
    changes
}

pub(crate) fn supplement(
    sources: [&Graph; 2],
    out: &Graph,
    modules: &mut [ModuleCheck],
    skipped: &[SkippedLink],
    findings: &mut Vec<Diagnostic>,
) -> Vec<CoordinateChange> {
    let [a, b] = sources;
    let comparable = comparable(sources, out, findings);
    if let (Some(x), Some(y)) = (anchor(a, b, out), anchor(b, a, out))
        && x.pointer != y.pointer
        && let Some(left) = support(a, b, out, x, y)
        && let Some(right) = support(b, a, out, y, x)
    {
        routes(a, out, (x, left), y, &comparable, &mut modules[0], findings);
        routes(
            b,
            out,
            (y, right),
            x,
            &comparable,
            &mut modules[1],
            findings,
        );
    }
    skipped_changes(sources, out, &comparable.common, skipped)
}

/// Corroborate a gained route with an independently traversed source path.
pub(crate) fn trace_origins(sources: [&Graph; 2], findings: &mut [Diagnostic]) {
    for other in sources {
        let Some(start) = other.root.and_then(|n| n.bom_ref.as_deref()) else {
            continue;
        };
        let mut gains = findings
            .iter_mut()
            .filter(|d| {
                d.module.is_some_and(|m| m != other.role)
                    && matches!(d.finding, Finding::NewReach { .. })
            })
            .peekable();
        if gains.peek().is_none() {
            continue;
        }
        let paths = other.bounded_paths(start, None);
        let by_url = destinations(&paths);
        for d in gains {
            if let Finding::NewReach { to, .. } = &d.finding
                && let Some(url) = coordinate(to)
                && let Some(target) = by_url.get(url)
            {
                d.other_source_path = paths.witness(target);
            }
        }
    }
}
