use sbomguard_core::{
    MappingHint, Verdict, reconcile, reconcile_with_hints,
    report::{MatchStatus, Role},
};
use serde_json::{Value, json};

const A: &str = include_str!("../../../examples/phase07/a.json");
const B: &str = include_str!("../../../examples/phase07/b.json");
const M: &str = include_str!("../../../examples/phase07/merged.json");
const LIB: &str = include_str!("../../../examples/phase03/a.json");
const EXTRA: &str = include_str!("../../../examples/phase03/b.json");
const BUILDS: &str = include_str!("../../../examples/phase03/merged.json");
fn hint() -> MappingHint {
    serde_json::from_str::<Vec<MappingHint>>(include_str!("../../../examples/phase07/mapping.json"))
        .unwrap()
        .remove(0)
}
fn build(i: usize, id: &str) -> MappingHint {
    MappingHint {
        source: Role::SourceA,
        source_pointer: "/components/0".into(),
        source_ref: "local".into(),
        merged_pointer: format!("/components/{i}"),
        merged_ref: id.into(),
    }
}
fn parse(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}

#[test]
fn rewritten_metadata_root_exposes_redirect_in_either_order() {
    for (a, b, role) in [(A, B, Role::SourceA), (B, A, Role::SourceB)] {
        let r = reconcile(a, b, M).unwrap();
        let root = r
            .mappings
            .iter()
            .find(|m| m.status == MatchStatus::Contextual)
            .unwrap();
        assert_eq!(root.sources[0].document, role);
        assert_eq!(root.selected.as_deref(), Some("/metadata/component"));
        assert!(root.evidence[0].both_roots);
        assert_eq!(root.evidence[0].outgoing_neighbors, 0);
        assert!(r.findings.iter().any(|f| f.code == "SG005"));
        let tx = r
            .mappings
            .iter()
            .find(|m| m.status == MatchStatus::Ambiguous)
            .unwrap();
        assert_eq!(tx.evidence[0].incoming_neighbors, 1);
        assert!(tx.selected.is_none());
        assert!(!r.edges_checked);
    }
}
#[test]
fn supplied_assignment_is_separate_from_automatic_resolution() {
    let r = reconcile_with_hints(A, B, M, &[hint()]).unwrap();
    assert!(r.edges_checked);
    assert_eq!(
        r.mappings
            .iter()
            .filter(|m| m.status == MatchStatus::Supplied)
            .count(),
        1
    );
    assert!(r.findings.iter().any(|f| f.code == "SG005"));
    assert!(!r.findings.iter().any(|f| f.code == "SG007"));
}
#[test]
fn invalid_assignments_are_errors() {
    for h in [
        MappingHint {
            source: Role::Merged,
            ..hint()
        },
        MappingHint {
            source: Role::SourceB,
            ..hint()
        },
        MappingHint {
            source_pointer: "/components/0".into(),
            ..hint()
        },
        MappingHint {
            merged_pointer: "/components/3".into(),
            ..hint()
        },
        MappingHint {
            source_ref: "wrong".into(),
            ..hint()
        },
        MappingHint {
            merged_ref: "wrong".into(),
            ..hint()
        },
    ] {
        assert!(reconcile_with_hints(A, B, M, &[h]).is_err());
    }
    assert!(reconcile_with_hints(A, B, M, &[hint(), hint()]).is_err());
}
#[test]
fn an_incoming_link_cannot_pick_the_build_it_points_to() {
    let r = reconcile(LIB, EXTRA, BUILDS).unwrap();
    let m = r
        .mappings
        .iter()
        .find(|m| m.status == MatchStatus::Ambiguous)
        .unwrap();
    assert!(m.selected.is_none());
    assert_eq!(
        m.evidence
            .iter()
            .map(|e| e.incoming_neighbors)
            .collect::<Vec<_>>(),
        [1, 0]
    );
    let correct = reconcile_with_hints(LIB, EXTRA, BUILDS, &[build(0, "runtime-a")]).unwrap();
    assert_eq!(correct.verdict, Verdict::Pass);
    let changed = reconcile_with_hints(LIB, EXTRA, BUILDS, &[build(1, "runtime-b")]).unwrap();
    assert!(changed.findings.iter().any(|f| f.code == "SG005"));
    let m = changed
        .mappings
        .iter()
        .find(|m| m.status == MatchStatus::Supplied)
        .unwrap();
    assert_eq!(m.candidates[1].package.hashes.len(), 1);
    assert!(m.sources[0].package.hashes.is_empty());
}
#[test]
fn conflicting_hash_or_qualifier_cannot_be_overridden() {
    let mut a = parse(LIB);
    a["components"][0]["hashes"] = json!([{"alg":"SHA-256","content":"c".repeat(64)}]);
    for s in [a.to_string(), LIB.replace("@1", "@1?arch=x64")] {
        assert!(reconcile_with_hints(&s, EXTRA, BUILDS, &[build(1, "runtime-b")]).is_err());
    }
}
#[test]
fn projected_key_also_bounds_losses_when_a_reference_breaks() {
    let mut m = parse(BUILDS);
    m["dependencies"][0]["dependsOn"] = json!(["missing"]);
    let r = reconcile_with_hints(LIB, EXTRA, &m.to_string(), &[build(0, "runtime-a")]).unwrap();
    assert!(r.findings.iter().any(|f| f.code == "SG002"));
    assert!(!r.findings.iter().any(|f| f.code == "SG004"));
}
#[test]
fn matched_digest_preserves_the_original_merged_root_in_evidence() {
    let mut a = parse(A);
    let mut m = parse(M);
    let shared = json!({"alg":"SHA-256","content":"a".repeat(64)});
    a["metadata"]["component"]["hashes"] = json!([shared]);
    m["metadata"]["component"]["hashes"] =
        json!([shared,{"alg":"SHA-512","content":"b".repeat(128)}]);
    m["dependencies"][0]["dependsOn"] = json!(["codec"]);
    let r = reconcile_with_hints(&a.to_string(), B, &m.to_string(), &[hint()]).unwrap();
    let root = r
        .mappings
        .iter()
        .find(|m| m.status == MatchStatus::Contextual)
        .unwrap();
    assert!(root.evidence[0].shared_digest);
    assert!(
        r.modules
            .iter()
            .filter_map(|x| x.merged_root.as_ref())
            .any(|x| x.package.hashes.len() == 2)
    );
    assert_eq!(r.verdict, Verdict::Pass);
}
#[test]
fn a_matched_parent_with_a_different_grandparent_is_insufficient() {
    let mut a = parse(LIB);
    a["components"][0]["components"] = json!([{"type":"library","name":"p","version":"1","bom-ref":"p","components":[{"type":"library","name":"leaf","purl":"pkg:generic/leaf","bom-ref":"l"}]}]);
    let mut m = a.clone();
    m["components"]
        .as_array_mut()
        .unwrap()
        .push(parse(BUILDS)["components"][2].clone());
    let count = |doc: &Value| {
        let r = reconcile(&a.to_string(), EXTRA, &doc.to_string()).unwrap();
        r.mappings
            .into_iter()
            .filter(|m| m.status == MatchStatus::Contextual)
            .map(|m| m.evidence[0].matched_ancestors)
            .collect::<Vec<_>>()
    };
    assert_eq!(count(&m), [2]);
    m["components"][1]["components"] = m["components"][0]
        .as_object_mut()
        .unwrap()
        .remove("components")
        .unwrap();
    assert!(count(&m).is_empty());
}
