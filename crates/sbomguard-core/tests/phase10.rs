use sbomguard_core::{
    Reconciliation, Verdict, reconcile,
    report::{Change, Confidence, Role},
};
use serde_json::{Value, json};
use std::collections::BTreeSet;

const A: &str = include_str!("../../../examples/phase10/a.json");
const B: &str = include_str!("../../../examples/phase10/b.json");
const M: &str = include_str!("../../../examples/phase10/merged.json");

fn parse(doc: &str) -> Value {
    serde_json::from_str(doc).unwrap()
}
fn check(m: &Value) -> Reconciliation {
    reconcile(A, B, &m.to_string()).unwrap()
}
fn deltas(r: &Reconciliation) -> usize {
    r.findings.iter().filter(|d| d.module.is_some()).count()
}

#[test]
fn a_shared_file_explains_two_gains_without_assigning_it() {
    for (a, b, portal) in [(A, B, Role::SourceA), (B, A, Role::SourceB)] {
        let r = reconcile(a, b, M).unwrap();
        assert_eq!(r.verdict, Verdict::Review);
        assert_eq!(deltas(&r), 2);
        assert!(!r.edges_checked);
        assert!(r.mappings.iter().all(|m| m.selected.is_none()));
        let d = r
            .findings
            .iter()
            .find(|d| d.module == Some(portal))
            .unwrap();
        assert_eq!(d.code, "SG008");
        assert_eq!(d.confidence, Confidence::Inferred);
        assert!(d.before.is_empty());
        assert_eq!(d.after[0].from.bom_ref, "front");
        assert_eq!(d.after[1].to.reference, "/dependencies/3/dependsOn/1");
        assert_eq!(d.other_source_path[0].from.name, "worker");
        assert_ne!(d.other_source_path[1].document, portal);
        assert_eq!(d.other_source_path[1].to.name, d.after[1].to.name);
        let p = r
            .modules
            .iter()
            .find(|m| m.document == portal)
            .unwrap()
            .provenance
            .as_ref()
            .unwrap();
        assert_eq!((p.versioned_before, p.versioned_after), (1, 2));
    }
}
#[test]
fn an_unreachable_destination_has_the_original_path() {
    let mut m = parse(M);
    m["dependencies"][3]["dependsOn"] = json!(["jobs"]);
    let r = check(&m);
    let loss = r.findings.iter().find(|d| d.code == "SG009").unwrap();
    assert_eq!(loss.module, Some(Role::SourceA));
    assert_eq!(loss.before[1].to.name, "layout");
    assert!(loss.other_source_path.is_empty() && loss.after.is_empty());
}
#[test]
fn another_root_and_provides_never_extend_a_route() {
    let mut m = parse(M);
    m["dependencies"][1]["dependsOn"] = json!(["ui", "back"]);
    m["dependencies"][1]["provides"] = json!(["jobs"]);
    m["dependencies"][2]["dependsOn"] = json!(["jobs"]);
    assert_eq!(deltas(&check(&m)), 0);
}
#[test]
fn broken_references_and_root_collisions_suppress_fallback() {
    for node in [
        json!({"name":"portal","type":"application","bom-ref":"other"}),
        json!({"name":"portal","type":"application","version":"1","bom-ref":"other"}),
        json!({"name":"unrelated","type":"application","bom-ref":"combined"}),
    ] {
        let mut m = parse(M);
        m["components"].as_array_mut().unwrap().push(node);
        let r = check(&m);
        assert_eq!(deltas(&r), 0);
        assert!(r.modules.iter().all(|m| m.provenance.is_none()));
    }
    let mut m = parse(M);
    m["dependencies"][0]["dependsOn"] = json!(["absent"]);
    assert_eq!(deltas(&check(&m)), 0);
}
#[test]
fn changed_or_missing_root_labels_cannot_anchor_graphs() {
    let mut m = parse(M);
    m["components"][0]["name"] = json!("renamed");
    assert_eq!(deltas(&check(&m)), 0);
    let mut a = parse(A);
    a["components"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type":"application","name":"worker","bom-ref":"other"}));
    assert_eq!(deltas(&reconcile(&a.to_string(), B, M).unwrap()), 0);
}
#[test]
fn lost_metadata_does_not_imply_lost_reachability() {
    let mut m = parse(M);
    m["components"][3].as_object_mut().unwrap().remove("purl");
    let r = check(&m);
    assert!(!r.findings.iter().any(|d| d.code == "SG009"));
    m["components"][3]["purl"] = json!("pkg:generic/layout@2");
    let r = check(&m);
    assert!(!r.findings.iter().any(|d| d.code == "SG009"));
}
#[test]
fn duplicate_builds_count_once_and_use_shortest_evidence() {
    let mut m = parse(M);
    let mut clone = m["components"][4].clone();
    clone["bom-ref"] = json!("other");
    clone["hashes"] = json!([{"alg":"SHA-256","content":"a".repeat(64)}]);
    m["components"].as_array_mut().unwrap().push(clone);
    m["dependencies"][1]["dependsOn"] = json!(["combined", "other"]);
    let r = check(&m);
    let gain = r
        .findings
        .iter()
        .find(|d| d.module == Some(Role::SourceA))
        .unwrap();
    assert_eq!(gain.after.len(), 1);
    assert_eq!(deltas(&r), 2);
}
#[test]
fn skipped_coordinate_link_is_separate_from_build_findings() {
    let mut a = parse(A);
    let leaf = json!({"type":"library","name":"api","version":"2","purl":"pkg:generic/api@2","bom-ref":"api"});
    a["components"].as_array_mut().unwrap().push(leaf.clone());
    a["dependencies"]
        .as_array_mut()
        .unwrap()
        .push(json!({"ref":"leaf","dependsOn":["api"]}));
    let mut m = parse(M);
    m["components"].as_array_mut().unwrap().push(leaf);
    m["components"][3]["hashes"] = json!([{"alg":"SHA-256","content":"a".repeat(64)}]);
    let r = reconcile(&a.to_string(), B, &m.to_string()).unwrap();
    assert_eq!(r.coordinate_changes.len(), 1);
    assert_eq!(r.coordinate_changes[0].change, Change::Lost);
    assert_eq!(
        r.coordinate_changes[0].witness.to.reference,
        "/dependencies/2/dependsOn/0"
    );
    assert!(r.findings.iter().all(|f| f.code != "SG004"));
    m["dependencies"]
        .as_array_mut()
        .unwrap()
        .push(json!({"ref":"ui","dependsOn":["api"]}));
    assert!(
        reconcile(&a.to_string(), B, &m.to_string())
            .unwrap()
            .coordinate_changes
            .is_empty()
    );
    let r = check(&m);
    assert!(r.coordinate_changes.is_empty()); // api absent on the input side
    a["dependencies"].as_array_mut().unwrap().pop();
    let r = reconcile(&a.to_string(), B, &m.to_string()).unwrap();
    assert_eq!(r.coordinate_changes[0].change, Change::Added);
}

#[test]
fn exhaustive_two_root_cycle_and_shared_node_matrix() {
    // Compare Rust BFS with boolean transitive closure for every combination
    // of eight oriented edges. Each root is a boundary for the other.
    let ids = ["front", "back", "combined", "ui", "jobs"];
    let edges = [
        (0, 2),
        (1, 2),
        (2, 3),
        (2, 4),
        (3, 2),
        (4, 2),
        (0, 1),
        (1, 0),
    ];
    for mask in 0..256 {
        let mut m = parse(M);
        let mut deps = vec![];
        for (i, (u, v)) in edges.iter().copied().enumerate() {
            if (mask >> i) & 1 == 1 {
                deps.push(json!({"ref":ids[u],"dependsOn":[ids[v]]}));
            }
        }
        m["dependencies"] = json!(deps);
        let r = check(&m);
        let mut expected = BTreeSet::new();
        for (root, role) in [(0, Role::SourceA), (1, Role::SourceB)] {
            let mut reached = [false; 5];
            reached[root] = true;
            for _ in 0..5 {
                for (i, (u, v)) in edges.iter().copied().enumerate() {
                    if (mask >> i) & 1 == 1 && reached[u] && v != 1 - root {
                        reached[v] = true;
                    }
                }
            }
            for (i, name) in [(3, "layout"), (4, "queue")] {
                if reached[i] != (i == root + 3) {
                    expected.insert((role, if reached[i] { "SG008" } else { "SG009" }, name));
                }
            }
        }
        let actual: BTreeSet<_> = r
            .findings
            .iter()
            .filter_map(|d| {
                Some((
                    d.module?,
                    d.code,
                    d.after.last().or_else(|| d.before.last())?.to.name.as_str(),
                ))
            })
            .collect();
        assert_eq!(actual, expected, "mask {mask}");
        assert_eq!(deltas(&r), expected.len());
    }
}
