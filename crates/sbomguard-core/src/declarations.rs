//! Document-local checks. Compare exact rows for duplicates, but use sets for
//! conflicts so reordering or repeating a target cannot manufacture a conflict.
use crate::{Declaration, Document, Finding, Reference, report::Relation};
use std::collections::{BTreeMap, BTreeSet};

fn lists(row: &Declaration) -> [(Relation, Option<&[Reference]>); 2] {
    [
        (Relation::DependsOn, row.depends_on.as_deref()),
        (Relation::Provides, row.provides.as_deref()),
    ]
}

impl Document {
    /// Report one finding per duplicate row group, conflicting field or repeated
    /// target in a list. Paths include the first occurrence as well as all repeats.
    pub fn declaration_findings(&self) -> Vec<Finding> {
        let mut by_id: BTreeMap<&str, Vec<&Declaration>> = BTreeMap::new();
        let mut issues = Vec::new();
        for row in self.dependencies().unwrap_or_default() {
            by_id.entry(&row.source.id).or_default().push(row);
            for (relation, targets) in lists(row) {
                let Some(targets) = targets else { continue };
                let mut seen = BTreeMap::new();
                let mut repeated: BTreeMap<&str, Vec<String>> = BTreeMap::new();
                for target in targets {
                    if let Some(first) = seen.insert(&target.id, &target.pointer) {
                        repeated
                            .entry(&target.id)
                            .or_insert_with(|| vec![first.clone()])
                            .push(target.pointer.clone());
                    }
                }
                for (target, paths) in repeated {
                    issues.push(Finding::RepeatedTarget {
                        id: row.source.id.clone(),
                        relation,
                        target: target.to_owned(),
                        paths,
                    });
                }
            }
        }
        for (id, rows) in by_id {
            if rows.len() < 2 {
                continue;
            }
            let mut copies = BTreeMap::<_, Vec<String>>::new();
            let mut fields = BTreeMap::<Relation, Vec<_>>::new();
            for row in rows {
                let path = row.source.pointer.strip_suffix("/ref").unwrap();
                let key = lists(row).map(|(relation, targets)| {
                    targets.map(|targets| {
                        let ids: Vec<_> = targets.iter().map(|r| r.id.as_str()).collect();
                        fields
                            .entry(relation)
                            .or_default()
                            .push((path, ids.iter().copied().collect::<BTreeSet<_>>()));
                        ids
                    })
                });
                copies.entry(key).or_default().push(path.to_owned());
            }
            for paths in copies.into_values().filter(|p| p.len() > 1) {
                issues.push(Finding::DuplicateDeclaration {
                    id: id.to_owned(),
                    paths,
                });
            }
            for (relation, declarations) in fields {
                // An omitted list makes no assertion, whereas [] explicitly declares no targets.
                if declarations
                    .iter()
                    .skip(1)
                    .any(|(_, set)| *set != declarations[0].1)
                {
                    issues.push(Finding::ConflictingDeclaration {
                        id: id.to_owned(),
                        relation,
                        paths: declarations
                            .iter()
                            .map(|(path, _)| format!("{path}/{}", relation.field()))
                            .collect(),
                    });
                }
            }
        }
        issues
    }
}

impl Relation {
    pub fn field(self) -> &'static str {
        match self {
            Self::DependsOn => "dependsOn",
            Self::Provides => "provides",
        }
    }
}
