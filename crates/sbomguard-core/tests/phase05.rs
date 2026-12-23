use sbomguard_core::{Document, Verdict, reconcile};
use serde_json::{Value, json};

fn library(version: &str) -> Value {
    json!({"type":"library","name":"collection","version":version,"purl":"pkg:gem/collection"})
}
fn doc(components: Vec<Value>) -> String {
    json!({"bomFormat":"CycloneDX","specVersion":"1.6","components":components}).to_string()
}
fn companion() -> Value {
    json!({"type":"file","name":"sidecar","version":"1"})
}

#[test]
fn cdxgen_style_empty_version_preserves_raw_evidence() {
    let input = doc(vec![library("")]);
    let d = Document::parse(&input).unwrap();
    let c = &d.occurrences()[0];
    assert_eq!(c.declared_version.as_deref(), Some(""));
    assert!(c.package.version.is_none());
    assert!(c.package.identity_issue().is_some());
    let result = reconcile(
        &input,
        &doc(vec![companion()]),
        &doc(vec![library(""), companion()]),
    )
    .unwrap();
    assert_eq!(result.verdict, Verdict::Review);
    assert!(!result.edges_checked);
}

#[test]
fn blank_version_does_not_override_a_versioned_purl() {
    let mut n = library(" ");
    n["purl"] = json!("pkg:gem/collection@7");
    let d = Document::parse(&doc(vec![n])).unwrap();
    assert_eq!(d.occurrences()[0].declared_version.as_deref(), Some(" "));
    assert_eq!(d.occurrences()[0].package.version.as_deref(), Some("7"));
    assert!(Document::parse(&doc(vec![library(&" ".repeat(1025))])).is_err());
}

#[test]
fn version_buckets_always_include_unversioned_candidates() {
    let a = doc(vec![library("7")]);
    let b = doc(vec![companion()]);
    let merged = doc(vec![library("8"), library(""), library("7"), companion()]);
    let r = reconcile(&a, &b, &merged).unwrap();
    let candidates = &r.mappings[r.findings[0].mapping.unwrap()].candidates;
    assert_eq!(
        candidates
            .iter()
            .map(|c| c.pointer.as_str())
            .collect::<Vec<_>>(),
        ["/components/1", "/components/2"]
    );
    let reverse = reconcile(
        &doc(vec![library("")]),
        &b,
        &doc(vec![library("8"), library("7"), companion()]),
    )
    .unwrap();
    assert_eq!(
        reverse.mappings[reverse.findings[0].mapping.unwrap()]
            .candidates
            .len(),
        2
    );
}

#[test]
fn same_name_versions_remain_distinct_after_reordering() {
    let mut nodes: Vec<_> = (0..500).map(|n| library(&n.to_string())).collect();
    let a = doc(nodes.clone());
    let b = doc(vec![companion()]);
    nodes.reverse();
    nodes.push(companion());
    let report = reconcile(&a, &b, &doc(nodes.clone())).unwrap();
    assert_eq!(report.verdict, Verdict::Pass);
    assert_eq!(report.mappings.len(), 501);
    nodes.remove(0);
    let report = reconcile(&a, &b, &doc(nodes)).unwrap();
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].code, "SG003");
}
