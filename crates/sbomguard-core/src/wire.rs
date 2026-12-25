//! JSON boundary. Optional keys may be absent, but explicit null is not a string or array.
use serde::{Deserialize, Deserializer};

fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

// Properties are optional evidence. Ignore unrelated or unusable metadata
// without turning a graph-policy restriction into a document parse error.
fn npm_installation<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    let value = serde_json::Value::deserialize(d)?;
    let Some(props) = value.as_array() else {
        return Ok(None);
    };
    let mut paths = props.iter().filter(|p| p["name"] == "cdx:npm:package:path");
    let path = paths.next().and_then(|p| p["value"].as_str());
    Ok(path.filter(|_| paths.next().is_none()).map(str::to_owned))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Bom {
    pub bom_format: String,
    pub spec_version: String,
    #[serde(default, deserialize_with = "present")]
    pub version: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    pub serial_number: Option<String>,
    #[serde(default)]
    pub metadata: Metadata,
    #[serde(default)]
    pub components: Vec<Component>,
    #[serde(default)]
    pub services: Vec<Service>,
    #[serde(default, deserialize_with = "present")]
    pub dependencies: Option<Vec<Dependency>>,
}

#[derive(Default, Deserialize)]
pub(crate) struct Metadata {
    #[serde(default, deserialize_with = "present")]
    pub component: Option<Component>,
}

#[derive(Deserialize)]
pub(crate) struct Component {
    #[serde(rename = "bom-ref", default, deserialize_with = "present")]
    pub id: Option<String>,
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    #[serde(default, deserialize_with = "present")]
    pub group: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub version: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub purl: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub cpe: Option<String>,
    #[serde(default)]
    pub hashes: Vec<Hash>,
    #[serde(default, rename = "properties", deserialize_with = "npm_installation")]
    pub npm_installation: Option<String>,
    #[serde(default)]
    pub components: Vec<Component>,
}

#[derive(Deserialize)]
pub(crate) struct Hash {
    pub alg: String,
    pub content: String,
}

#[derive(Deserialize)]
pub(crate) struct Service {
    #[serde(rename = "bom-ref", default, deserialize_with = "present")]
    pub id: Option<String>,
    pub name: String,
    #[serde(default, deserialize_with = "present")]
    pub group: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub version: Option<String>,
    #[serde(default)]
    pub services: Vec<Service>,
}

#[derive(Deserialize)]
pub(crate) struct Dependency {
    #[serde(rename = "ref")]
    pub source: String,
    #[serde(rename = "dependsOn", default, deserialize_with = "present")]
    pub depends_on: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    pub provides: Option<Vec<String>>,
}

pub(crate) fn decode(text: &str) -> Result<Bom, String> {
    let mut parser = serde_json::Deserializer::from_str(text.trim_start_matches('\u{feff}'));
    let doc: Bom = serde_path_to_error::deserialize(&mut parser).map_err(|e| {
        use serde_path_to_error::Segment;
        let mut path = String::new();
        for seg in e.path() {
            match seg {
                Segment::Seq { index } => path.push_str(&format!("/{index}")),
                Segment::Map { key } => {
                    path.push_str(&format!("/{}", key.replace('~', "~0").replace('/', "~1")))
                }
                _ => {}
            }
        }
        format!("{path}: {}", e.inner())
    })?;
    parser.end().map_err(|e| e.to_string())?;
    if doc.bom_format != "CycloneDX" {
        return Err("/bomFormat: expected CycloneDX".into());
    }
    if doc.spec_version != "1.6" {
        return Err("/specVersion: expected CycloneDX 1.6 JSON".into());
    }
    if doc.version == Some(0) {
        return Err("/version: expected a positive integer".into());
    }
    Ok(doc)
}
