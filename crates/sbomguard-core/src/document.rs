//! Read-only CycloneDX 1.6 inventory and declared graph projection.
use crate::{Digest, Finding, Package, wire};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// An occurrence is addressed by its JSON pointer within one specific document.
#[derive(Clone, Debug, Serialize)]
pub struct Occurrence {
    pub pointer: String,
    pub parent: Option<String>,
    pub bom_ref: Option<String>,
    pub declared_version: Option<String>,
    pub raw_purl: Option<String>,
    pub package: Package,
}

#[derive(Clone, Debug, Serialize)]
pub struct Reference {
    pub id: String,
    pub pointer: String,
}

/// None and Some(empty) retain the difference between omitted and explicit lists.
#[derive(Clone, Debug, Serialize)]
pub struct Declaration {
    pub source: Reference,
    pub depends_on: Option<Vec<Reference>>,
    pub provides: Option<Vec<Reference>>,
}

#[derive(Debug)]
pub enum Resolution<'a> {
    Unknown,
    Unique(&'a Occurrence),
    Ambiguous(Vec<&'a Occurrence>),
}

#[derive(Clone, Debug, Serialize)]
pub struct Document {
    pub version: u64,
    pub serial_number: Option<String>,
    nodes: Vec<Occurrence>,
    dependencies: Option<Vec<Declaration>>,
    #[serde(skip)]
    definitions: BTreeMap<String, Vec<usize>>,
    #[serde(skip)]
    pub(crate) npm_installations: BTreeMap<String, String>,
}

const KINDS: &[&str] = &[
    "application",
    "framework",
    "library",
    "container",
    "platform",
    "operating-system",
    "device",
    "device-driver",
    "firmware",
    "file",
    "machine-learning-model",
    "data",
    "cryptographic-asset",
];
const ALGORITHMS: &[&str] = &[
    "MD5",
    "SHA-1",
    "SHA-256",
    "SHA-384",
    "SHA-512",
    "SHA3-256",
    "SHA3-384",
    "SHA3-512",
    "BLAKE2b-256",
    "BLAKE2b-384",
    "BLAKE2b-512",
    "BLAKE3",
];

fn nonempty(value: &str, path: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("{path}: blank value"));
    }
    Ok(())
}
fn reference(id: String, pointer: String) -> Result<Reference, String> {
    nonempty(&id, &pointer)?;
    Ok(Reference { id, pointer })
}
fn targets(ids: Option<Vec<String>>, path: &str) -> Result<Option<Vec<Reference>>, String> {
    ids.map(|list| {
        list.into_iter()
            .enumerate()
            .map(|(i, id)| reference(id, format!("{path}/{i}")))
            .collect()
    })
    .transpose()
}

impl Document {
    /// Decode inventory, nesting, identities and two relationship types. The parser
    /// retains broken references for inspection. It does not validate unrelated metadata.
    pub fn parse(text: &str) -> Result<Self, String> {
        let raw = wire::decode(text)?;
        let mut doc = Self {
            version: raw.version.unwrap_or(1),
            serial_number: raw.serial_number,
            nodes: Vec::new(),
            dependencies: None,
            definitions: BTreeMap::new(),
            npm_installations: BTreeMap::new(),
        };
        if let Some(root) = raw.metadata.component {
            doc.component(root, "/metadata/component".into(), None)?;
        }
        for (i, c) in raw.components.into_iter().enumerate() {
            doc.component(c, format!("/components/{i}"), None)?;
        }
        for (i, s) in raw.services.into_iter().enumerate() {
            doc.service(s, format!("/services/{i}"), None)?;
        }
        if let Some(rows) = raw.dependencies {
            let mut dependencies = Vec::new();
            for (i, d) in rows.into_iter().enumerate() {
                let path = format!("/dependencies/{i}");
                dependencies.push(Declaration {
                    source: reference(d.source, format!("{path}/ref"))?,
                    depends_on: targets(d.depends_on, &format!("{path}/dependsOn"))?,
                    provides: targets(d.provides, &format!("{path}/provides"))?,
                });
            }
            doc.dependencies = Some(dependencies);
        }
        Ok(doc)
    }

    /// Private comparison copy only. References still refer to the original JSON.
    pub(crate) fn aligned(&self, aliases: &BTreeMap<String, Package>) -> Self {
        let mut copy = self.clone();
        for node in &mut copy.nodes {
            if let Some(key) = aliases.get(&node.pointer) {
                node.package = key.clone();
            }
        }
        copy
    }

    pub fn occurrences(&self) -> &[Occurrence] {
        &self.nodes
    }
    pub fn dependencies(&self) -> Option<&[Declaration]> {
        self.dependencies.as_deref()
    }
    pub fn root(&self) -> Option<&Occurrence> {
        self.nodes
            .first()
            .filter(|n| n.pointer == "/metadata/component")
    }
    pub fn resolve(&self, id: &str) -> Resolution<'_> {
        match self.definitions.get(id).map(Vec::as_slice) {
            None => Resolution::Unknown,
            Some([i]) => Resolution::Unique(&self.nodes[*i]),
            Some(indices) => {
                Resolution::Ambiguous(indices.iter().map(|i| &self.nodes[*i]).collect())
            }
        }
    }
    /// Report local reference and dependency declaration issues.
    pub fn reference_findings(&self) -> Vec<Finding> {
        let mut issues = self.inventory_findings();
        issues.extend(self.declaration_findings());
        issues
    }

    pub(crate) fn inventory_findings(&self) -> Vec<Finding> {
        let mut issues = Vec::new();
        for (id, indices) in &self.definitions {
            if indices.len() > 1 {
                issues.push(Finding::Duplicate {
                    id: id.clone(),
                    paths: indices
                        .iter()
                        .map(|i| format!("{}/bom-ref", self.nodes[*i].pointer))
                        .collect(),
                });
            }
        }
        for row in self.dependencies().unwrap_or_default() {
            for r in std::iter::once(&row.source)
                .chain(row.depends_on.iter().flatten())
                .chain(row.provides.iter().flatten())
            {
                if !self.definitions.contains_key(&r.id) {
                    issues.push(Finding::Dangling {
                        id: r.id.clone(),
                        path: r.pointer.clone(),
                    });
                }
            }
        }
        issues
    }

    fn register(
        &mut self,
        mut package: Package,
        id: Option<String>,
        path: &str,
        parent: Option<&str>,
    ) -> Result<(), String> {
        nonempty(&package.name, &format!("{path}/name"))?;
        if package
            .version
            .as_ref()
            .is_some_and(|v| v.chars().count() > 1024)
        {
            return Err(format!("{path}/version: too long"));
        }
        if let Some(cpe) = &package.cpe {
            nonempty(cpe, &format!("{path}/cpe"))?;
        }
        if let Some(key) = &id {
            nonempty(key, &format!("{path}/bom-ref"))?;
            self.definitions
                .entry(key.clone())
                .or_default()
                .push(self.nodes.len());
        }
        let raw_purl = package.purl.clone();
        // CycloneDX 1.6 permits empty version strings. Preserve the wire value
        // while keeping blank values out of identity comparisons.
        let declared_version = package.version.clone();
        package.version = package.version.filter(|v| !v.trim().is_empty());
        package.normalize(path)?;
        self.nodes.push(Occurrence {
            pointer: path.to_owned(),
            parent: parent.map(str::to_owned),
            bom_ref: id,
            declared_version,
            raw_purl,
            package,
        });
        Ok(())
    }

    fn component(
        &mut self,
        c: wire::Component,
        path: String,
        parent: Option<&str>,
    ) -> Result<(), String> {
        if let Some(location) = c.npm_installation {
            self.npm_installations.insert(path.clone(), location);
        }
        if !KINDS.contains(&c.kind.as_str()) {
            return Err(format!("{path}/type: unknown CycloneDX 1.6 component type"));
        }
        let mut hashes = BTreeSet::new();
        for (i, h) in c.hashes.into_iter().enumerate() {
            if !ALGORITHMS.contains(&h.alg.as_str()) {
                return Err(format!("{path}/hashes/{i}/alg: unsupported algorithm"));
            }
            if !matches!(h.content.len(), 32 | 40 | 64 | 96 | 128)
                || !h.content.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(format!(
                    "{path}/hashes/{i}/content: expected hexadecimal digest"
                ));
            }
            hashes.insert(Digest {
                algorithm: h.alg,
                value: h.content.to_ascii_lowercase(),
            });
        }
        self.register(
            Package {
                kind: c.kind,
                name: c.name,
                group: c.group,
                version: c.version,
                purl: c.purl,
                cpe: c.cpe,
                hashes,
            },
            c.id,
            &path,
            parent,
        )?;
        for (i, child) in c.components.into_iter().enumerate() {
            self.component(child, format!("{path}/components/{i}"), Some(&path))?;
        }
        Ok(())
    }

    fn service(
        &mut self,
        s: wire::Service,
        path: String,
        parent: Option<&str>,
    ) -> Result<(), String> {
        self.register(
            Package {
                kind: "service".into(),
                name: s.name,
                group: s.group,
                version: s.version,
                purl: None,
                cpe: None,
                hashes: BTreeSet::new(),
            },
            s.id,
            &path,
            parent,
        )?;
        for (i, child) in s.services.into_iter().enumerate() {
            self.service(child, format!("{path}/services/{i}"), Some(&path))?;
        }
        Ok(())
    }
}
