//! Compare structural context independently of the dependency graph being tested.
use crate::{Document, Occurrence, Package, graph::Graph, report::*};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

/// An operator assertion bound to both document roles, pointers and local IDs.
/// Never taken from the SBOM itself.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MappingHint {
    pub source: Role,
    pub source_pointer: String,
    pub source_ref: String,
    pub merged_pointer: String,
    pub merged_ref: String,
}

#[derive(Default)]
struct Neighbors<'a> {
    incoming: BTreeSet<&'a Package>,
    outgoing: BTreeSet<&'a Package>,
}

struct Index<'a> {
    nodes: BTreeMap<&'a str, &'a Occurrence>,
    neighbors: BTreeMap<&'a str, Neighbors<'a>>,
}

impl<'a> Index<'a> {
    fn new(doc: &'a Document, g: &Graph<'a>, anchors: &BTreeSet<&Package>) -> Self {
        let nodes = doc
            .occurrences()
            .iter()
            .map(|n| (n.pointer.as_str(), n))
            .collect();
        let mut neighbors = BTreeMap::<&str, Neighbors>::new();
        for h in &g.hops {
            if h.relation != Relation::DependsOn {
                continue;
            }
            if anchors.contains(&h.from.package) {
                neighbors
                    .entry(&h.to.pointer)
                    .or_default()
                    .incoming
                    .insert(&h.from.package);
            }
            if anchors.contains(&h.to.package) {
                neighbors
                    .entry(&h.from.pointer)
                    .or_default()
                    .outgoing
                    .insert(&h.to.package);
            }
        }
        Self { nodes, neighbors }
    }
}

// Require the entire containment chain to agree on unique, independently
// resolved ancestors. Array positions and matching local ID strings carry no weight.
fn ancestry(
    left: &Index,
    right: &Index,
    source: &str,
    target: &str,
    anchors: &BTreeSet<&Package>,
) -> usize {
    let mut a = left.nodes[source];
    let mut b = right.nodes[target];
    let mut count = 0;
    loop {
        match (&a.parent, &b.parent) {
            (None, None) => return count,
            (Some(x), Some(y)) => {
                a = left.nodes[x.as_str()];
                b = right.nodes[y.as_str()];
                if a.package != b.package || !anchors.contains(&a.package) {
                    return 0;
                }
                count += 1;
            }
            _ => return 0,
        }
    }
}

fn shared_digest(a: &Package, b: &Package) -> bool {
    a.hashes
        .intersection(&b.hashes)
        .any(|d| !matches!(d.algorithm.as_str(), "MD5" | "SHA-1") && d.value.len() >= 64)
}

fn reject(
    source: &Location,
    candidate: &Location,
    claims: &BTreeMap<String, usize>,
    out: &Graph,
) -> Option<&'static str> {
    let (a, b) = (&source.package, &candidate.package);
    if let Some(issue) = a.contradiction().or_else(|| b.contradiction()) {
        return Some(issue);
    }
    if !a.compatible(b) {
        return Some("Conflicting identity evidence.");
    }
    if source.bom_ref.is_none() || candidate.bom_ref.is_none() || out.duplicate_keys.contains(b) {
        return Some("Both definitions need a unique local reference.");
    }
    if claims[&candidate.pointer] != 1
        || out.nodes(b).len() != 1
        || (a != b && !out.nodes(a).is_empty())
    {
        return Some("Competing source claims or indistinguishable output occurrences.");
    }
    None
}

/// Return the small set of output keys that need projection onto a source key.
pub(crate) fn resolve<'a>(
    mappings: &mut [Mapping],
    docs: [&'a Document; 3],
    graphs: [&Graph<'a>; 3],
    hints: &[MappingHint],
) -> Result<BTreeMap<String, Package>, String> {
    let mut aliases = BTreeMap::new();
    if hints.is_empty() && !mappings.iter().any(|m| m.status == MatchStatus::Ambiguous) {
        return Ok(aliases);
    }
    let mut requested = BTreeMap::new();
    let mut targets = BTreeSet::new();
    for hint in hints {
        if hint.source == Role::Merged
            || !targets.insert(&hint.merged_pointer)
            || requested
                .insert((hint.source, hint.source_pointer.as_str()), hint)
                .is_some()
        {
            return Err("mapping: expected distinct source and output occurrences".into());
        }
    }
    let mut claims = BTreeMap::<String, usize>::new();
    for c in mappings.iter().flat_map(|m| &m.candidates) {
        *claims.entry(c.pointer.clone()).or_default() += 1;
    }
    let out = graphs[2];
    let anchors: BTreeSet<_> = mappings
        .iter()
        .filter(|m| m.status == MatchStatus::Exact && claims[&m.candidates[0].pointer] == 1)
        .map(|m| &out.nodes(&m.sources[0].package)[0].package)
        .collect();
    let indexes: [Index; 3] = std::array::from_fn(|i| Index::new(docs[i], graphs[i], &anchors));
    let right = &indexes[2];
    for m in mappings {
        if m.status != MatchStatus::Ambiguous {
            continue;
        }
        let [source] = m.sources.as_slice() else {
            continue;
        };
        let left = &indexes[usize::from(source.document == Role::SourceB)];
        let hint = requested.remove(&(source.document, source.pointer.as_str()));
        for c in &m.candidates {
            let (incoming, outgoing) = match (
                left.neighbors.get(source.pointer.as_str()),
                right.neighbors.get(c.pointer.as_str()),
            ) {
                (Some(x), Some(y)) => (
                    x.incoming.intersection(&y.incoming).count(),
                    x.outgoing.intersection(&y.outgoing).count(),
                ),
                _ => (0, 0),
            };
            m.evidence.push(CandidateEvidence {
                pointer: c.pointer.clone(),
                same_purl: source.package.purl.is_some() && source.package.purl == c.package.purl,
                shared_digest: shared_digest(&source.package, &c.package),
                both_roots: source.pointer == "/metadata/component"
                    && c.pointer == "/metadata/component",
                matched_ancestors: ancestry(left, right, &source.pointer, &c.pointer, &anchors),
                incoming_neighbors: incoming,
                outgoing_neighbors: outgoing,
                blocked_reason: reject(source, c, &claims, out),
            });
        }
        // Never use a preserved edge to pick a winner. This avoids hiding an
        // actual redirect by choosing whichever build the merger pointed to.
        let (selected, status, reason) = if let Some(h) = hint {
            let Some(i) = m
                .candidates
                .iter()
                .position(|c| c.pointer == h.merged_pointer)
            else {
                return Err("mapping: incompatible or unknown merged occurrence".into());
            };
            let c = &m.candidates[i];
            if source.bom_ref.as_ref() != Some(&h.source_ref)
                || c.bom_ref.as_ref() != Some(&h.merged_ref)
            {
                return Err("mapping: stale source or merged reference".into());
            }
            let e = &m.evidence[i];
            if let Some(problem) = e.blocked_reason {
                return Err(format!("mapping: {problem}"));
            }
            if !e.same_purl && !e.shared_digest {
                return Err(
                    "mapping: require an equal normalized PURL or a shared strong digest".into(),
                );
            }
            (
                i,
                MatchStatus::Supplied,
                "Operator assignment validated against both definitions and compatible identity evidence.",
            )
        } else {
            let [e] = m.evidence.as_slice() else {
                continue;
            };
            if let Some(reason) = e.blocked_reason {
                m.reason = reason;
                continue;
            }
            let c = &m.candidates[0];
            let identical = e.same_purl && source.package == c.package;
            let reason = if e.same_purl && e.shared_digest {
                "Unique compatible coordinate and matching digest."
            } else if identical && e.both_roots {
                "Unique normalized PURL and matching metadata root roles."
            } else if identical && e.matched_ancestors > 0 {
                "Unique normalized PURL under the same independently matched ancestry."
            } else {
                continue;
            };
            (0, MatchStatus::Contextual, reason)
        };
        let c = &m.candidates[selected];
        if c.package != source.package {
            aliases.insert(c.pointer.clone(), source.package.clone());
        }
        m.status = status;
        m.selected = Some(c.pointer.clone());
        m.reason = reason;
    }
    if !requested.is_empty() {
        return Err(
            "mapping: source must be a single unresolved occurrence in the specified input".into(),
        );
    }
    Ok(aliases)
}
