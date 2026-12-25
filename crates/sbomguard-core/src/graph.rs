//! Graphs are indexed by document-local IDs. Only comparison projects edges onto packages.
use crate::{Document, Finding, Occurrence, Package, Reference, Resolution, report::*};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, Copy)]
pub(crate) struct Hop<'d> {
    pub role: Role,
    pub relation: Relation,
    pub from: &'d Occurrence,
    pub to: &'d Occurrence,
    source: &'d Reference,
    target: &'d Reference,
}

impl Hop<'_> {
    pub fn skipped(&self, reason: &'static str) -> SkippedLink {
        SkippedLink {
            document: self.role,
            relation: self.relation,
            from: self.source.clone(),
            to: self.target.clone(),
            reason,
        }
    }
    pub fn target_pointer(&self) -> &str {
        &self.target.pointer
    }

    pub fn link(&self) -> Link {
        fn endpoint(node: &Occurrence, reference: &Reference) -> Endpoint {
            Endpoint {
                name: node.package.name.clone(),
                bom_ref: reference.id.clone(),
                definition: node.pointer.clone(),
                reference: reference.pointer.clone(),
            }
        }
        Link {
            document: self.role,
            relation: self.relation,
            from: endpoint(self.from, self.source),
            to: endpoint(self.to, self.target),
        }
    }
}

pub(crate) struct Graph<'d> {
    pub document: &'d Document,
    pub role: Role,
    pub root: Option<&'d Occurrence>,
    pub locations: BTreeMap<&'d Package, Vec<&'d Occurrence>>,
    pub problems: Vec<Finding>,
    pub hops: Vec<Hop<'d>>,
    pub unresolved: Vec<SkippedLink>,
    pub duplicate_keys: BTreeSet<&'d Package>,
    adjacency: BTreeMap<&'d str, BTreeMap<&'d str, Hop<'d>>>,
}

impl<'d> Graph<'d> {
    pub fn build(doc: &'d Document, role: Role) -> Self {
        let mut g = Self {
            document: doc,
            role,
            root: doc.root(),
            locations: BTreeMap::new(),
            // Row diagnostics do not make a resolvable inventory ambiguous.
            problems: doc.inventory_findings(),
            hops: vec![],
            unresolved: vec![],
            duplicate_keys: BTreeSet::new(),
            adjacency: BTreeMap::new(),
        };
        for node in doc.occurrences() {
            g.locations.entry(&node.package).or_default().push(node);
        }
        for issue in &g.problems {
            if let Finding::Duplicate { id, .. } = issue
                && let Resolution::Ambiguous(nodes) = doc.resolve(id)
            {
                g.duplicate_keys
                    .extend(nodes.into_iter().map(|n| &n.package));
            }
        }
        for row in doc.dependencies().unwrap_or_default() {
            let from = doc.resolve(&row.source.id);
            for (relation, targets) in [
                (Relation::DependsOn, &row.depends_on),
                (Relation::Provides, &row.provides),
            ] {
                for target in targets.iter().flatten() {
                    let (Resolution::Unique(from), Resolution::Unique(to)) =
                        (&from, doc.resolve(&target.id))
                    else {
                        g.unresolved.push(SkippedLink {
                            document: role,
                            relation,
                            from: row.source.clone(),
                            to: target.clone(),
                            reason: "A local definition is absent or duplicated.",
                        });
                        continue;
                    };
                    let hop = Hop {
                        role,
                        relation,
                        from,
                        to,
                        source: &row.source,
                        target,
                    };
                    g.hops.push(hop);
                    if relation == Relation::DependsOn {
                        g.adjacency
                            .entry(&row.source.id)
                            .or_default()
                            .entry(&target.id)
                            .or_insert(hop);
                    }
                }
            }
        }
        g
    }
    pub fn nodes(&self, key: &Package) -> &[&'d Occurrence] {
        self.locations.get(key).map_or(&[], Vec::as_slice)
    }

    /// Keep one predecessor per occurrence. Equal-length routes are ordered by local ID.
    pub fn paths(&self, start: &'d str, roots: &BTreeSet<&Package>) -> Paths<'d> {
        self.traverse(start, |hop| roots.contains(&hop.to.package))
    }

    pub fn bounded_paths(&self, start: &'d str, boundary: Option<&str>) -> Paths<'d> {
        self.traverse(start, |hop| Some(hop.target.id.as_str()) == boundary)
    }

    fn traverse(&self, start: &'d str, blocked: impl Fn(&Hop) -> bool) -> Paths<'d> {
        let mut paths = Paths {
            discovery: Vec::new(),
            predecessors: BTreeMap::new(),
            destinations: BTreeMap::new(),
        };
        let mut queue = VecDeque::from([start]);
        while let Some(id) = queue.pop_front() {
            if let Some(next) = self.adjacency.get(id) {
                for (&target, &hop) in next {
                    if target == start || blocked(&hop) || paths.predecessors.contains_key(target) {
                        continue;
                    }
                    paths.predecessors.insert(target, hop);
                    if let std::collections::btree_map::Entry::Vacant(e) =
                        paths.destinations.entry(&hop.to.package)
                    {
                        e.insert(target);
                        paths.discovery.push(&hop.to.package);
                    }
                    queue.push_back(target);
                }
            }
        }
        paths
    }
}

pub(crate) struct Paths<'d> {
    pub discovery: Vec<&'d Package>,
    predecessors: BTreeMap<&'d str, Hop<'d>>,
    pub destinations: BTreeMap<&'d Package, &'d str>,
}
impl Paths<'_> {
    pub fn witness(&self, key: &Package) -> Vec<Link> {
        let mut id = self.destinations[key];
        let mut path = vec![];
        while let Some(hop) = self.predecessors.get(id) {
            path.push(hop.link());
            id = &hop.source.id;
        }
        path.reverse();
        path
    }
}
