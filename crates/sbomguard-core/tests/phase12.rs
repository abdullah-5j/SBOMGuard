use sbomguard_core::{
    Finding, Reconciliation, reconcile,
    report::{Confidence, MatchStatus, Role},
};
use serde_json::{Value, json};

const A: &str = include_str!("../../../examples/phase10/a.json");
const B: &str = include_str!("../../../examples/phase10/b.json");
const M: &str = include_str!("../../../examples/phase10/merged.json");

fn doc(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}
fn enriched() -> Value {
    let mut m = doc(M);
    m["components"][0]["version"] = json!("8.0");
    m
}
fn withheld(r: Reconciliation) {
    assert!(r.modules.iter().all(|m| m.provenance.is_none()));
    assert!(r.findings.iter().all(|f| f.module.is_none()));
}

#[test]
fn added_version_anchors_a_boundary_without_assigning_a_build() {
    let m = enriched().to_string();
    for (a, b, role) in [(A, B, Role::SourceA), (B, A, Role::SourceB)] {
        let r = reconcile(a, b, &m).unwrap();
        let p = r
            .modules
            .iter()
            .find(|m| m.document == role)
            .unwrap()
            .provenance
            .as_ref()
            .unwrap();
        assert_eq!(p.version_support.as_deref(), Some("pkg:generic/layout@1"));
        assert_eq!(p.merged_anchor.bom_ref.as_deref(), Some("front"));
        assert!(
            r.mappings
                .iter()
                .any(|m| m.sources[0].package.name == "portal"
                    && m.status == MatchStatus::Ambiguous
                    && m.selected.is_none())
        );
        let gains: Vec<_> = r.findings.iter().filter(|f| f.code == "SG008").collect();
        assert_eq!(gains.len(), 2);
        assert!(gains.iter().all(|d| d.confidence == Confidence::Inferred));
    }
}

#[test]
fn enrichment_needs_unchanged_exclusive_reachable_evidence() {
    let mut disconnected = enriched();
    disconnected["dependencies"][1]["dependsOn"] = json!(["jobs"]);
    withheld(reconcile(A, B, &disconnected.to_string()).unwrap());

    let mut shared = doc(B);
    shared["components"].as_array_mut().unwrap().push(json!({
        "type":"library","name":"layout","version":"1","bom-ref":"shared","purl":"pkg:generic/layout@1"
    }));
    withheld(reconcile(A, &shared.to_string(), &enriched().to_string()).unwrap());
    let mut repeated = enriched();
    let mut copy = repeated["components"][3].clone();
    copy["bom-ref"] = json!("other");
    repeated["components"].as_array_mut().unwrap().push(copy);
    withheld(reconcile(A, B, &repeated.to_string()).unwrap());
}

#[test]
fn competing_or_changed_root_evidence_stays_unresolved() {
    let mut m = enriched();
    m["components"].as_array_mut().unwrap().push(json!({
        "type":"application","name":"portal","version":"2","bom-ref":"competitor"
    }));
    withheld(reconcile(A, B, &m.to_string()).unwrap());
    for (k, v) in [
        ("group", "new"),
        ("purl", "pkg:generic/portal@8.0"),
        ("name", "other"),
    ] {
        let mut m = enriched();
        m["components"][0][k] = json!(v);
        withheld(reconcile(A, B, &m.to_string()).unwrap());
    }
    let mut a = doc(A);
    a["metadata"]["component"]["version"] = json!("7.0");
    withheld(reconcile(&a.to_string(), B, &enriched().to_string()).unwrap());
}

#[test]
fn full_removal_has_separate_inventory_and_source_path_evidence() {
    let mut m = doc(M);
    m["components"].as_array_mut().unwrap().remove(3);
    m["dependencies"][3]["dependsOn"] = json!(["jobs"]);
    let r = reconcile(A, B, &m.to_string()).unwrap();
    assert_eq!(r.findings.iter().filter(|d| d.code == "SG003").count(), 1);
    let losses: Vec<_> = r.findings.iter().filter(|d| d.code == "SG009").collect();
    assert_eq!(losses.len(), 1);
    let d = losses[0];
    assert_eq!(d.module, Some(Role::SourceA));
    assert_eq!(d.before.len(), 2);
    assert_eq!(d.before[1].to.bom_ref, "leaf");
    assert!(d.after.is_empty() && d.reason.contains("absent from the merged inventory"));
}

#[test]
fn matching_debian_epoch_allows_path_evidence_only() {
    for (ty, epoch, enabled) in [
        ("deb", "1", true),
        ("deb", "2", false),
        ("generic", "1", false),
        ("deb", "abc", false),
    ] {
        let mut a = doc(A);
        let mut m = doc(M);
        for node in [&mut a["components"][1], &mut m["components"][3]] {
            node["version"] = json!("1:4.0");
            node["purl"] = json!(format!("pkg:{ty}/debian/layout@4.0?epoch={epoch}"));
        }
        m["dependencies"][3]["dependsOn"] = json!(["jobs"]);
        let r = reconcile(&a.to_string(), B, &m.to_string()).unwrap();
        assert_eq!(
            r.findings
                .iter()
                .any(|d| matches!(d.finding, Finding::LostReach { .. })),
            enabled
        );
        assert!(
            r.mappings.iter().any(
                |m| m.sources[0].package.name == "layout" && m.status == MatchStatus::Ambiguous
            )
        );
    }
}

#[test]
fn an_alternate_path_preserves_membership_after_direct_loss() {
    let mut a = doc(A);
    let mut b = doc(B);
    let mut m = doc(M);
    for n in [
        &mut a["metadata"]["component"],
        &mut b["metadata"]["component"],
    ] {
        n["version"] = json!("1");
    }
    for i in 0..=2 {
        m["components"][i]["version"] = json!("1");
    }
    a["components"][0]["version"] = json!("1");
    b["components"][0]["version"] = json!("1");
    a["dependencies"][0]["dependsOn"] = json!(["lock", "leaf"]);
    let r = reconcile(&a.to_string(), &b.to_string(), &m.to_string()).unwrap();
    assert!(r.findings.iter().any(|d| d.code == "SG004"));
    assert!(r.findings.iter().all(|d| d.code != "SG009"));
    assert_eq!(r.findings.iter().filter(|d| d.code == "SG008").count(), 2);
}
