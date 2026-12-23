use sbomguard_core::{
    Verdict, reconcile,
    report::{Change, CoverageStatus, Relation, Role},
    verify,
};
use serde_json::{Value, json};

const A: &str = include_str!("../../../examples/phase06/a.json");
const B: &str = include_str!("../../../examples/phase06/b.json");
const M: &str = include_str!("../../../examples/phase06/merged.json");
fn parse(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}
fn clean() -> Value {
    let mut m = parse(M);
    m["dependencies"][1]["dependsOn"] = json!(["codec"]);
    m
}
fn check(m: &Value) -> sbomguard_core::Reconciliation {
    reconcile(A, B, &m.to_string()).unwrap()
}

#[test]
fn redirect_survives_unrelated_ambiguity_in_both_orders() {
    for (a, b, role) in [(A, B, Role::SourceA), (B, A, Role::SourceB)] {
        let r = reconcile(a, b, M).unwrap();
        assert_eq!(r.verdict, Verdict::Inconsistent);
        assert!(!r.edges_checked);
        assert_eq!(r.coverage.status, CoverageStatus::Partial);
        assert_eq!(r.coverage.percent, Some(75.0));
        assert_eq!((r.coverage.checked, r.coverage.total), (6, 8));
        assert_eq!(r.coverage.sources.skipped, 1);
        assert_eq!(r.coverage.merged.skipped, 1);
        assert_eq!(r.findings.len(), 2);
        assert_eq!(r.findings[0].code, "SG007");
        assert_eq!(r.findings[1].code, "SG005");
        assert_eq!(r.findings[1].before[0].document, role);
        assert_eq!(r.findings[1].after[0].to.name, "cache");
        assert_eq!(r.skipped_links[0].to.pointer, "/dependencies/0/dependsOn/1");
        assert_eq!(r.skipped_links[1].to.id, "runtime-a");
    }
    assert_eq!(verify(A, B, M).unwrap(), verify(B, A, M).unwrap());
}

#[test]
fn uncertain_neighbor_does_not_mask_known_loss_or_manufacture_a_redirect() {
    let mut m = clean();
    m["dependencies"][0]["dependsOn"] = json!(["runtime-b", "cache"]);
    let r = check(&m);
    assert_eq!(
        r.findings.iter().map(|d| d.code).collect::<Vec<_>>(),
        ["SG007", "SG004", "SG006"]
    );
    assert_eq!(r.findings[1].before[0].to.name, "feature");
    assert_eq!(r.findings[2].after[0].to.name, "cache");
}

#[test]
fn both_ambiguous_candidates_are_skipped_and_clean_module_still_runs() {
    for id in ["runtime-a", "runtime-b"] {
        let mut m = clean();
        m["dependencies"][0]["dependsOn"][1] = json!(id);
        let r = check(&m);
        assert_eq!(r.verdict, Verdict::Review);
        assert!(
            r.relationships
                .unwrap()
                .iter()
                .all(|x| x.change == Change::Preserved)
        );
        assert!(
            r.modules
                .iter()
                .any(|x| x.document == Role::SourceA && x.skipped_reason.is_some())
        );
        assert!(
            r.modules
                .iter()
                .any(|x| x.document == Role::SourceB && x.reachable_after == Some(1))
        );
    }
}

#[test]
fn a_broken_sibling_keeps_confirmed_links_and_cannot_create_a_false_loss() {
    let mut m = parse(M);
    m["dependencies"][0]["dependsOn"][0] = json!("absent");
    let r = check(&m);
    assert_eq!(
        r.findings.iter().map(|f| f.code).collect::<Vec<_>>(),
        ["SG002", "SG007", "SG005"]
    );
    assert_eq!(r.skipped_links.len(), 4);
    assert_eq!(r.coverage.checked, 4);
    assert!(
        r.skipped_links
            .iter()
            .any(|s| s.document == Role::SourceA && s.to.id == "feature")
    );
}

#[test]
fn duplicate_output_definition_does_not_select_a_winner() {
    let mut m = parse(M);
    m["components"][4]["bom-ref"] = json!("runtime-a");
    let r = check(&m);
    assert!(r.findings.iter().any(|f| f.code == "SG001"));
    assert!(r.findings.iter().any(|f| f.code == "SG005"));
    assert!(
        r.relationships
            .unwrap()
            .iter()
            .flat_map(|row| &row.after)
            .all(|l| l.to.bom_ref != "runtime-a")
    );
    assert!(
        r.skipped_links
            .iter()
            .any(|s| s.document == Role::Merged && s.to.id == "runtime-a")
    );
}

#[test]
fn bad_target_does_not_suppress_preserved_sibling_or_provides_loss() {
    let mut a = parse(A);
    a["dependencies"][0]["provides"] = json!(["feature"]);
    let mut m = clean();
    m["dependencies"][0]["dependsOn"][1] = json!("absent");
    let r = reconcile(&a.to_string(), B, &m.to_string()).unwrap();
    let d = r.findings.iter().find(|f| f.code == "SG011").unwrap();
    assert_eq!(d.before[0].relation, Relation::Provides);
    assert!(
        r.relationships
            .unwrap()
            .iter()
            .any(|row| row.change == Change::Preserved && row.after[0].to.name == "feature")
    );
}

#[test]
fn an_unresolved_sender_does_not_invent_a_deleted_target() {
    let mut m = parse(M);
    m["dependencies"][2]["ref"] = json!("missing");
    let r = check(&m);
    assert!(
        r.skipped_links
            .iter()
            .any(|l| l.document == Role::SourceB && l.to.id == "cache")
    );
    assert!(
        !r.findings
            .iter()
            .any(|d| d.before.iter().any(|l| l.from.name == "worker"))
    );
}

#[test]
fn withholding_and_empty_graphs_have_distinct_coverage() {
    let a = include_str!("../../../examples/phase03/a.json");
    let b = include_str!("../../../examples/phase03/b.json");
    let m = include_str!("../../../examples/phase03/merged.json");
    let r = reconcile(a, b, m).unwrap();
    assert_eq!(r.coverage.status, CoverageStatus::Withheld);
    assert_eq!(r.coverage.percent, Some(0.0));
    assert!(r.relationships.is_none());
    let empty = reconcile(b, b, b).unwrap();
    assert_eq!(empty.coverage.status, CoverageStatus::Complete);
    assert_eq!(empty.coverage.percent, None);
    assert!(empty.relationships.unwrap().is_empty());
}

#[test]
fn unconnected_identity_keeps_review_even_at_full_link_coverage() {
    let mut a = parse(A);
    let mut m = clean();
    for doc in [&mut a, &mut m] {
        doc["dependencies"][0]["dependsOn"] = json!(["feature"]);
    }
    let r = reconcile(&a.to_string(), B, &m.to_string()).unwrap();
    assert_eq!(r.coverage.percent, Some(100.0));
    assert_eq!(r.coverage.status, CoverageStatus::Partial);
    assert_eq!(r.verdict, Verdict::Review);
    assert!(r.modules.iter().all(|m| m.skipped_reason.is_none()));
}
