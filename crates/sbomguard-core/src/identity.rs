//! Identity evidence is separate from the document-local reference.
use packageurl::PackageUrl;
use serde::Serialize;
use std::{collections::BTreeSet, fmt, str::FromStr};

/// A checksum declaration supplied by the author. No digest is computed here.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Digest {
    pub algorithm: String,
    pub value: String,
}

/// Exact, comparable evidence. A reference or array position never enters this key.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Package {
    pub kind: String,
    pub name: String,
    pub group: Option<String>,
    pub version: Option<String>,
    pub purl: Option<String>,
    pub cpe: Option<String>,
    pub hashes: BTreeSet<Digest>,
}

impl Package {
    pub(crate) fn normalize(&mut self, path: &str) -> Result<(), String> {
        if let Some(raw) = &self.purl {
            let mut url = PackageUrl::from_str(raw).map_err(|e| format!("{path}/purl: {e}"))?;
            if let Some(v) = url.version() {
                if self.version.is_none() {
                    self.version = Some(v.to_owned());
                }
            } else if let Some(v) = &self.version {
                url.with_version(v.clone())
                    .map_err(|e| format!("{path}/version: {e}"))?;
            }
            self.purl = Some(url.to_string());
        }
        Ok(())
    }

    /// Candidate test only. Missing evidence is never a wildcard for equality.
    pub(crate) fn compatible(&self, other: &Self) -> bool {
        fn agrees(a: &Option<String>, b: &Option<String>) -> bool {
            !matches!((a,b),(Some(l),Some(r)) if l!=r)
        }
        self.kind == other.kind
            && self.name == other.name
            && agrees(&self.group, &other.group)
            && agrees(&self.version, &other.version)
            && self.same_coordinate(other)
            && agrees(&self.cpe, &other.cpe)
            && !self.hashes.iter().any(|d| {
                other
                    .hashes
                    .iter()
                    .any(|e| d.algorithm == e.algorithm && d.value != e.value)
            })
    }

    // Treat version omission as incomplete evidence only when all the other
    // URL parts (including qualifiers and subpath) agree.
    fn same_coordinate(&self, other: &Self) -> bool {
        let (Some(a), Some(b)) = (&self.purl, &other.purl) else {
            return true;
        };
        if a == b {
            return true;
        }
        if self.version.is_some() && other.version.is_some() {
            return false;
        }
        let (Ok(mut l), Ok(mut r)) = (PackageUrl::from_str(a), PackageUrl::from_str(b)) else {
            return false;
        };
        l.without_version();
        r.without_version();
        l == r
    }

    /// First reason why even an exact repeat of this evidence needs review.
    /// This is a merge policy, separate from JSON input validation.
    pub(crate) fn contradiction(&self) -> Option<&'static str> {
        if let (Some(url), Some(declared)) = (&self.purl, &self.version)
            && let Ok(url) = PackageUrl::from_str(url)
            && url.version().is_some_and(|v| v != declared)
        {
            return Some("component version disagrees with PURL version");
        }
        self.digest_issue()
    }

    // For path membership only, accept a Debian or RPM epoch represented separately
    // in the URL. Never discard a qualifier or alter build matching.
    pub(crate) fn consistent_coordinate(&self) -> bool {
        let (Some(raw), Some(declared)) = (&self.purl, &self.version) else {
            return false;
        };
        let Ok(url) = PackageUrl::from_str(raw) else {
            return false;
        };
        let Some(version) = url.version() else {
            return false;
        };
        if self.digest_issue().is_some() {
            return false;
        }
        if matches!(url.ty(), "deb" | "rpm")
            && let Some(epoch) = url.qualifiers().get("epoch")
        {
            if epoch.is_empty() || !epoch.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            if let Some((prefix, rest)) = declared.split_once(':') {
                return prefix == epoch
                    && rest == version
                    && (url.ty() != "rpm" || !rest.contains(':'));
            }
        }
        declared == version
    }

    fn digest_issue(&self) -> Option<&'static str> {
        for digest in &self.hashes {
            let length = match digest.algorithm.as_str() {
                "MD5" => 32,
                "SHA-1" => 40,
                "SHA-256" | "SHA3-256" | "BLAKE2b-256" => 64,
                "SHA-384" | "SHA3-384" | "BLAKE2b-384" => 96,
                "SHA-512" | "SHA3-512" | "BLAKE2b-512" => 128,
                // BLAKE3 supports variable-length output.
                _ => continue,
            };
            if digest.value.len() != length {
                return Some("digest length disagrees with declared algorithm");
            }
        }
        if self
            .hashes
            .iter()
            .zip(self.hashes.iter().skip(1))
            .any(|(x, y)| x.algorithm == y.algorithm)
        {
            return Some("conflicting digests for one algorithm");
        }
        None
    }

    pub fn identity_issue(&self) -> Option<&'static str> {
        if let Some(issue) = self.contradiction() {
            return Some(issue);
        }
        if self.version.is_none() && self.cpe.is_none() && self.hashes.is_empty() {
            return Some("no version, CPE or digest to distinguish builds");
        }
        None
    }
}

impl fmt::Display for Package {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(g) = &self.group {
            write!(f, "{g}/")?;
        }
        write!(f, "{}", self.name)?;
        if let Some(v) = &self.version {
            write!(f, "@{v}")?;
        }
        if let Some(p) = &self.purl {
            write!(f, " [{p}]")?;
        }
        if let Some(cpe) = &self.cpe {
            write!(f, " [{cpe}]")?;
        }
        for d in &self.hashes {
            write!(f, " [{}={}]", d.algorithm, d.value)?;
        }
        Ok(())
    }
}
