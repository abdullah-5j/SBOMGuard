use sbomguard_core::{Document, Policy, Verdict, reconcile_documents};
use serde_json::{Value, json};

const A: &str = include_str!("../../../examples/phase13/a.json");
const B: &str = include_str!("../../../examples/phase13/b.json");
const CLEAN: &str = include_str!("../../../examples/phase13/merged.json");
const CHANGE: &str = include_str!("../../../examples/phase13/changed.json");

fn parse(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn decision(a: &str, b: &str, merged: &str) -> (Verdict, u8) {
    let docs = [a, b, merged].map(|s| Document::parse(s).unwrap());
    let [a, b, m] = docs.each_ref();
    let r = reconcile_documents(a, b, m).unwrap();
    let before = serde_json::to_value(&r).unwrap();
    let strict = Policy::Strict.decide(&r, docs.each_ref());
    assert_eq!(strict.exit_code, u8::from(r.verdict != Verdict::Pass));
    let graph = Policy::StrictGraph.decide(&r, docs.each_ref());
    assert_eq!(before, serde_json::to_value(&r).unwrap());
    (r.verdict, graph.exit_code)
}

#[test]
fn unique_declarations_allow_id_and_order_changes_but_retain_review() {
    for (a, b) in [(A, B), (B, A)] {
        assert_eq!(decision(a, b, CLEAN), (Verdict::Review, 0));
        assert_eq!(decision(a, b, CHANGE).1, 1);
    }
}

#[test]
fn ambiguous_skipped_link_cannot_silently_change() {
    let mut m = parse(CLEAN);
    for row in m["dependencies"].as_array_mut().unwrap() {
        if row["ref"] == "a" {
            row["dependsOn"] = json!([]);
        }
    }
    // Without PURLs the omitted target is invisible to coordinate checks.
    let stripped = |s: &str| {
        let mut d = parse(s);
        for n in d["components"].as_array_mut().unwrap() {
            n.as_object_mut().unwrap().remove("purl");
        }
        d.to_string()
    };
    assert_eq!(
        decision(&stripped(A), &stripped(B), &stripped(CLEAN)),
        (Verdict::Review, 0)
    );
    assert_eq!(
        decision(&stripped(A), &stripped(B), &stripped(&m.to_string())),
        (Verdict::Review, 1)
    );
}

#[test]
fn omitted_empty_or_extra_rows_and_provides_are_distinct() {
    let mut m = parse(CLEAN);
    m["dependencies"][0]
        .as_object_mut()
        .unwrap()
        .remove("dependsOn");
    assert_eq!(decision(A, B, &m.to_string()).1, 1);
    m["dependencies"].as_array_mut().unwrap().remove(0);
    assert_eq!(decision(A, B, &m.to_string()).1, 1);
    let mut m = parse(CLEAN);
    m["dependencies"][1]["provides"] = json!(["x"]);
    assert_eq!(decision(A, B, &m.to_string()).1, 1);
    let mut m = parse(CLEAN);
    m["dependencies"][0]["provides"] = json!([]);
    assert_eq!(decision(A, B, &m.to_string()).1, 1);
}

#[test]
fn competing_candidates_changed_versions_and_broken_ids_fail_closed() {
    let mut m = parse(CLEAN);
    m["components"].as_array_mut().unwrap().push(json!({
        "type":"application","name":"catalog","bom-ref":"third","version":"2"
    }));
    assert_eq!(decision(A, B, &m.to_string()).1, 1);
    let mut m = parse(CLEAN);
    m["metadata"]["component"]["version"] = json!("1");
    assert_eq!(decision(A, B, &m.to_string()).1, 1);
    let mut m = parse(CLEAN);
    m["components"][0]["bom-ref"] = json!("x");
    assert_eq!(decision(A, B, &m.to_string()), (Verdict::Inconsistent, 1));
    let mut m = parse(CLEAN);
    m["components"][0]["bom-ref"] = json!("unknown");
    assert_eq!(decision(A, B, &m.to_string()), (Verdict::Inconsistent, 1));
}

#[test]
fn missing_graph_or_unreferenced_components_prevent_relief() {
    let mut a = parse(A);
    a.as_object_mut().unwrap().remove("dependencies");
    let mut m = parse(CLEAN);
    m["dependencies"]
        .as_array_mut()
        .unwrap()
        .retain(|r| r["ref"] != "a" && r["ref"] != "x");
    assert_eq!(decision(&a.to_string(), B, &m.to_string()).1, 1);
    let mut a = parse(A);
    let mut m = parse(CLEAN);
    let extra = json!({"type":"library","name":"unknown"});
    for doc in [&mut a, &mut m] {
        doc["components"]
            .as_array_mut()
            .unwrap()
            .push(extra.clone());
    }
    assert_eq!(decision(&a.to_string(), B, &m.to_string()).1, 1);
}

#[test]
fn repeated_identical_builds_do_not_gain_assignments() {
    let b = B.replace("scheduler", "format");
    let m = CLEAN.replace("scheduler", "format");
    assert_eq!(decision(A, &b, &m).1, 1);
}
