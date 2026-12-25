use sbomguard_core::{Document, Finding, Policy, Verdict, reconcile_documents, report::Relation};
use serde_json::{Value, json};

fn doc(ids: &[&str], rows: Value) -> Document {
    let nodes:Vec<_> = ids.iter().map(|id| json!({"type":"library","name":id,"version":"1","bom-ref":id,"purl":format!("pkg:generic/{id}@1")})).collect();
    Document::parse(&json!({"bomFormat":"CycloneDX","specVersion":"1.6","components":nodes,"dependencies":rows}).to_string()).unwrap()
}

#[test]
fn identical_rows_keep_every_pointer_and_an_independent_conflict() {
    let m = doc(
        &["s", "x", "y"],
        json!([
            {"ref":"s","dependsOn":["x"]},{"ref":"y"},
            {"dependsOn":["x"],"ref":"s"},{"ref":"s","dependsOn":["y"]},{"ref":"s","dependsOn":["x"]}
        ]),
    );
    let issues = m.reference_findings();
    assert_eq!(issues.len(), 2);
    assert!(
        matches!(&issues[0],Finding::DuplicateDeclaration{id,paths} if id=="s" && paths==&["/dependencies/0","/dependencies/2","/dependencies/4"])
    );
    assert!(
        matches!(&issues[1],Finding::ConflictingDeclaration{relation:Relation::DependsOn,paths,..} if paths.len()==4 && paths[2]=="/dependencies/3/dependsOn")
    );
    assert_eq!(m.dependencies().unwrap().len(), 5);
}

#[test]
fn order_presence_and_relation_boundaries_are_not_conflicts() {
    let d = doc(
        &["a", "b", "x", "y"],
        json!([
          {"ref":"a","dependsOn":["x","y"]},{"ref":"a","dependsOn":["y","x"]},
          {"ref":"a","provides":["x"]},{"ref":"b"},{"ref":"b","dependsOn":[]},
          {"ref":"b","provides":["x","y"]}
        ]),
    );
    assert!(d.reference_findings().is_empty());
}

#[test]
fn repeated_targets_are_local_and_keep_nonadjacent_slots() {
    let d = doc(
        &["a", "b", "x", "y"],
        json!([
          {"ref":"a","dependsOn":["x","y","x","x"],"provides":["x","x"]},
          {"ref":"b","dependsOn":["x"]},{"ref":"a","dependsOn":["y","x"]}
        ]),
    );
    let issues = d.reference_findings();
    assert_eq!(issues.len(), 2);
    assert!(issues.iter().all(|f| f.code() == "SG012" && !f.is_review()));
    assert!(
        matches!(&issues[0],Finding::RepeatedTarget{id,relation:Relation::DependsOn,target,paths} if id=="a" && target=="x" && paths==&["/dependencies/0/dependsOn/0","/dependencies/0/dependsOn/2","/dependencies/0/dependsOn/3"])
    );
    assert!(
        matches!(&issues[1],Finding::RepeatedTarget{relation:Relation::Provides,paths,..} if paths==&["/dependencies/0/provides/0","/dependencies/0/provides/1"])
    );
}

#[test]
fn conflicting_explicit_lists_request_review_and_do_not_hide_edges() {
    let a = doc(&["a", "x"], json!([{"ref":"a","provides":["x"]}]));
    let b = doc(&["b"], json!([]));
    let m = doc(
        &["a", "x", "b"],
        json!([{"ref":"a","provides":[]},{"ref":"a","provides":["x"]}]),
    );
    let r = reconcile_documents(&a, &b, &m).unwrap();
    assert_eq!(r.report_version, 5);
    assert_eq!(r.verdict, Verdict::Review);
    assert!(r.edges_checked);
    assert_eq!(r.findings.len(), 1);
    assert_eq!(r.findings[0].code, "SG011");
    assert_eq!(r.findings[0].level, "review");
    assert_eq!(Policy::Default.decide(&r, [&a, &b, &m]).exit_code, 0);
    for policy in [Policy::Strict, Policy::StrictGraph, Policy::StrictAssembly] {
        assert_eq!(policy.decide(&r, [&a, &b, &m]).exit_code, 1);
    }
}

#[test]
fn duplicate_rows_and_targets_do_not_mask_lost_edges() {
    let a = doc(&["a", "x", "y"], json!([{"ref":"a","dependsOn":["x","y"]}]));
    let b = doc(&["b"], json!([]));
    let m = doc(
        &["a", "x", "y", "b"],
        json!([{"ref":"a","dependsOn":["x","x"]},{"ref":"a","dependsOn":["x","x"]}]),
    );
    let r = reconcile_documents(&a, &b, &m).unwrap();
    assert_eq!(r.verdict, Verdict::Inconsistent);
    assert!(r.edges_checked);
    for code in ["SG010", "SG012", "SG004"] {
        assert!(r.findings.iter().any(|d| d.code == code));
    }
    assert!(!r.findings.iter().any(|d| d.code == "SG011"));
}

#[test]
fn unreliable_sources_are_identified_without_blame_on_the_merge() {
    let a = doc(&["a"], json!([]));
    let bad = doc(&["b"], json!([{"ref":"b"},{"ref":"b"}]));
    assert!(
        reconcile_documents(&a, &bad, &a)
            .unwrap_err()
            .contains("source B: SG010")
    );
    let bad = doc(&["b"], json!([{"ref":"b","dependsOn":["b","b"]}]));
    assert!(
        reconcile_documents(&bad, &a, &a)
            .unwrap_err()
            .contains("source A: SG012")
    );
}
