use sbomguard_core::{Finding, Verdict, verify};
use serde_json::{Value, json};
use std::{fs, path::Path};

fn input(case: &str, side: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/inputs")
        .join(case)
        .join(format!("{side}.cdx.json"));
    fs::read_to_string(path).unwrap()
}

// An independent, lossless control: keep both complete graphs, prefixing every local ID.
fn qualify(v: &mut Value, side: &str) {
    if let Some(id) = v.as_str() {
        *v = json!(format!("{side}:{id}"));
    }
}
fn prefix_tree(c: &mut Value, side: &str) {
    qualify(&mut c["bom-ref"], side);
    if let Some(children) = c.get_mut("components").and_then(Value::as_array_mut) {
        for child in children {
            prefix_tree(child, side)
        }
    }
}
fn baseline(case: &str) -> (String, String, Value) {
    let a = input(case, "a");
    let b = input(case, "b");
    let mut components = Vec::new();
    let mut dependencies = Vec::new();
    for (side, text) in [("a", &a), ("b", &b)] {
        let mut d: Value = serde_json::from_str(text).unwrap();
        let mut root = d["metadata"]["component"].take();
        root["components"] = d["components"].take();
        prefix_tree(&mut root, side);
        components.push(root);
        for entry in d["dependencies"].as_array_mut().unwrap() {
            qualify(&mut entry["ref"], side);
            for target in entry["dependsOn"].as_array_mut().unwrap() {
                qualify(target, side)
            }
            dependencies.push(entry.take());
        }
    }
    (
        a,
        b,
        json!({"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
        "metadata":{"component":{"type":"application","name":"aggregate","version":"1","bom-ref":"root"}},
        "components":components,"dependencies":dependencies}),
    )
}

#[test]
fn eight_lossless_reference_merges_pass() {
    for case in [
        "fanout",
        "nested",
        "reuse-id",
        "same-ref",
        "separate",
        "shared-child",
        "shared-root",
        "versions",
    ] {
        let (a, b, m) = baseline(case);
        let report = verify(&a, &b, &m.to_string()).unwrap();
        assert_eq!(report.verdict(), Verdict::Pass, "{case}: {report:?}");
        assert!(report.edges_checked);
    }
}
#[test]
fn dangling_destination_withholds_edge_claims() {
    let (a, b, mut m) = baseline("separate");
    m["dependencies"][0]["dependsOn"][0] = json!("unknown");
    let r = verify(&a, &b, &m.to_string()).unwrap();
    assert_eq!(
        r.findings,
        vec![Finding::Dangling {
            id: "unknown".into(),
            path: "/dependencies/0/dependsOn/0".into()
        }]
    );
    assert!(!r.edges_checked);
}
#[test]
fn dangling_source_is_reported_even_for_an_empty_list() {
    let (a, b, mut m) = baseline("separate");
    m["dependencies"][0] = json!({"ref":"missing","dependsOn":[]});
    let r = verify(&a, &b, &m.to_string()).unwrap();
    assert_eq!(r.findings[0].code(), "SG002");
    assert!(!r.edges_checked);
}
#[test]
fn additional_dependency_has_its_own_code() {
    let (a, b, mut m) = baseline("separate");
    m["dependencies"][0]["dependsOn"]
        .as_array_mut()
        .unwrap()
        .push(json!("b:module-b-dep"));
    let r = verify(&a, &b, &m.to_string()).unwrap();
    assert!(
        matches!(r.findings.as_slice(),[Finding::Added{from,to}, Finding::NewReach{root,to:destination}]
        if from.name=="feature-a" && to.name=="util-b" && root.name=="module-a" && destination==to)
    );
    assert_eq!(r.findings[0].code(), "SG006");
}
#[test]
fn multiple_changes_are_not_guessed_to_be_redirects() {
    let (a, b, mut m) = baseline("separate");
    m["dependencies"][0]["dependsOn"] = json!(["b:module-b-dep", "b:module-b-feature"]);
    let r = verify(&a, &b, &m.to_string()).unwrap();
    assert_eq!(
        r.findings.iter().map(Finding::code).collect::<Vec<_>>(),
        ["SG004", "SG006", "SG006", "SG008", "SG008", "SG009"]
    );
}
#[test]
fn source_with_broken_links_is_not_a_trusted_baseline() {
    let (a, b, m) = baseline("separate");
    let bad = a.replace("module-a-dep", "module-a-feature");
    let msg = verify(&bad, &b, &m.to_string()).unwrap_err();
    assert!(msg.contains("source A") && msg.contains("Duplicate"));
}
#[test]
fn unsupported_format_and_bad_json_fail_explicitly() {
    let (a, b, mut m) = baseline("separate");
    m["specVersion"] = json!("1.7");
    assert!(verify(&a, &b, &m.to_string()).unwrap_err().contains("1.6"));
    assert!(verify(&a, &b, "{").unwrap_err().contains("merged"));
    assert!(verify(&a, &a, &m.to_string()).is_err());
}
#[test]
fn cycles_and_duplicate_package_occurrences_are_walked_by_local_id() {
    let (mut a, b, mut m) = baseline("fanout");
    let mut doc: Value = serde_json::from_str(&a).unwrap();
    doc["dependencies"]
        .as_array_mut()
        .unwrap()
        .push(json!({"ref":"module-a-dep","dependsOn":["module-a-bridge"]}));
    a = doc.to_string();
    m["dependencies"]
        .as_array_mut()
        .unwrap()
        .push(json!({"ref":"a:module-a-dep","dependsOn":["a:module-a-bridge"]}));
    assert_eq!(
        verify(&a, &b, &m.to_string()).unwrap().verdict(),
        Verdict::Pass
    );
}
