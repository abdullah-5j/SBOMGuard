use sbomguard_core::{Document, Finding, Policy, reconcile, reconcile_documents};
use serde_json::{Value, json};

const A: &str = include_str!("../../../examples/phase13/a.json");
const B: &str = include_str!("../../../examples/phase13/b.json");
const MERGED: &str = include_str!("../../../examples/phase13/merged.json");

fn doc(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn policies(m: &Value) -> [u8; 3] {
    let docs = [A, B, &m.to_string()].map(|s| Document::parse(s).unwrap());
    let [a, b, c] = docs.each_ref();
    let r = reconcile_documents(a, b, c).unwrap();
    [Policy::Strict, Policy::StrictGraph, Policy::StrictAssembly]
        .map(|p| p.decide(&r, docs.each_ref()).exit_code)
}

fn wrapped() -> Value {
    let mut m = doc(MERGED);
    let root = m["metadata"]["component"].take();
    m["components"].as_array_mut().unwrap().push(root);
    m["metadata"]["component"] =
        json!({"name":"bundle","version":"1","type":"application","bom-ref":"w"});
    m["dependencies"]
        .as_array_mut()
        .unwrap()
        .push(json!({"ref":"w","dependsOn":["b","a"]}));
    m
}

#[test]
fn assembly_tolerates_only_omitted_empty_leaves_under_verified_wrapper() {
    let mut m = wrapped();
    assert_eq!(policies(&m), [1, 0, 0]);
    m["dependencies"][0]
        .as_object_mut()
        .unwrap()
        .remove("dependsOn");
    assert_eq!(policies(&m), [1, 1, 0]);
    m["dependencies"].as_array_mut().unwrap().remove(0);
    assert_eq!(policies(&m), [1, 1, 0]);
    m["dependencies"][0]["dependsOn"] = json!([]);
    assert_eq!(policies(&m), [1; 3]);
    let mut flat = doc(MERGED);
    flat["dependencies"].as_array_mut().unwrap().remove(0);
    assert_eq!(policies(&flat), [1; 3]);
}

#[test]
fn assembly_rejects_competing_roots_unexpected_edges_and_identity_changes() {
    for targets in [json!(["x", "b"]), json!(["a"]), json!(["a", "b", "x"])] {
        let mut m = wrapped();
        m["dependencies"][4]["dependsOn"] = targets;
        assert_eq!(policies(&m), [1; 3]);
    }
    for (ptr, val) in [
        ("/metadata/component/name", json!("catalog")),
        ("/components/0/version", json!("2")),
    ] {
        let mut m = wrapped();
        *m.pointer_mut(ptr).unwrap() = val;
        assert_eq!(policies(&m), [1; 3]);
    }
    let mut m = wrapped();
    m["dependencies"][0]["provides"] = json!(["b"]);
    assert_eq!(policies(&m), [1; 3]);
    let mut m = wrapped();
    m["components"][2]["hashes"] = json!([{"alg":"SHA-256","content":"a".repeat(64)}]);
    assert_eq!(policies(&m), [1; 3]);
}

#[test]
fn wrapper_cannot_reparent_packages_to_the_other_source() {
    let mut m = wrapped();
    let [y, mut b, x, mut a] = [0, 1, 2, 3].map(|i| m["components"][i].take());
    m["components"] = json!([]);
    m["dependencies"].as_array_mut().unwrap().pop();
    a["components"] = json!([x]);
    b["components"] = json!([y]);
    m["metadata"]["component"]["components"] = json!([a, b]);
    assert_eq!(policies(&m), [1, 0, 0]);
    a["components"] = json!([y]);
    b["components"] = json!([x]);
    m["metadata"]["component"]["components"] = json!([a, b]);
    assert_eq!(policies(&m), [1; 3]);
}

#[test]
fn rpm_path_requires_consistent_epoch_and_release() {
    let b = include_str!("../../../examples/phase10/b.json");
    for (declared, epoch, enabled) in [
        ("2:4.0-1.el9", "2", true),
        ("0:4.0-1.el9", "0", true),
        ("1:4.0-1.el9", "2", false),
        ("a:4.0-1.el9", "a", false),
        ("2:4.0-2.el9", "2", false),
        ("2:2:4.0-1.el9", "2", false),
    ] {
        let mut a = doc(include_str!("../../../examples/phase10/a.json"));
        let mut m = doc(include_str!("../../../examples/phase10/merged.json"));
        for node in [&mut a["components"][1], &mut m["components"][3]] {
            node["version"] = json!(declared);
            node["purl"] = json!(format!("pkg:rpm/vendor/layout@4.0-1.el9?epoch={epoch}"));
        }
        m["dependencies"][3]["dependsOn"] = json!(["jobs"]);
        let r = reconcile(&a.to_string(), b, &m.to_string()).unwrap();
        assert_eq!(
            r.findings
                .iter()
                .any(|d| matches!(d.finding, Finding::LostReach { .. })),
            enabled,
            "{declared}"
        );
    }
}

fn isolated() -> [Value; 3] {
    let mut a = doc(A);
    let mut b = doc(B);
    let mut m = doc(MERGED);
    let z = json!({"type":"library","name":"core","version":"1","purl":"pkg:generic/core@1","bom-ref":"z"});
    for d in [&mut a, &mut m] {
        d["metadata"]["component"]["type"] = json!("file");
        d["components"].as_array_mut().unwrap().push(z.clone());
    }
    b["metadata"]["component"]["version"] = json!("1");
    m["components"][1]["version"] = json!("1");
    m["metadata"]["component"]["version"] = json!("1");
    a["dependencies"] = json!([{"ref":"dep","dependsOn":["z"]}]);
    m["dependencies"][0]["dependsOn"] = json!(["z"]);
    m["dependencies"][1]["dependsOn"] = json!(["y"]);
    [a, b, m]
}

fn traced([a, b, m]: [Value; 3]) -> bool {
    let r = reconcile(&a.to_string(), &b.to_string(), &m.to_string()).unwrap();
    let supported = r.modules.iter().any(|n| {
        n.provenance
            .as_ref()
            .is_some_and(|p| p.isolated_inventory == Some(2))
    });
    supported
        && r.findings
            .iter()
            .any(|d| matches!(d.finding, Finding::NewReach { .. }))
}

#[test]
fn isolated_file_requires_preserved_internal_links_and_a_peer_destination() {
    assert!(traced(isolated()));
    for (i, target) in [
        (0, json!([])),
        (1, json!(["z"])),
        (1, json!([])),
        (3, json!([])),
    ] {
        let [a, b, mut m] = isolated();
        m["dependencies"][i]["dependsOn"] = target;
        assert!(!traced([a, b, m]));
    }
}

#[test]
fn isolated_file_rejects_incoming_edges_competition_and_extra_nodes() {
    let [mut a, b, mut m] = isolated();
    a["dependencies"][0]["dependsOn"] = json!(["z", "root"]);
    m["dependencies"][0]["dependsOn"] = json!(["z", "a"]);
    assert!(!traced([a, b, m]));
    for name in ["catalog", "unknown"] {
        let [a, b, mut m] = isolated();
        m["components"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name":name,"type":"file","version":"2","bom-ref":"extra"}));
        assert!(!traced([a, b, m]));
    }
}
