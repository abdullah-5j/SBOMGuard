use sbomguard_core::{Document, Policy, Verdict, reconcile_documents, report::MatchStatus};
use serde_json::{Value, json};

fn fixture() -> [Value; 3] {
    [
        include_str!("../../../examples/phase22/a.json"),
        include_str!("../../../examples/phase22/b.json"),
        include_str!("../../../examples/phase22/merged.json"),
    ]
    .map(|text| serde_json::from_str::<Value>(text).unwrap())
}

fn check(values: &[Value; 3], expected: u8) {
    let docs = values
        .each_ref()
        .map(|v| Document::parse(&v.to_string()).unwrap());
    for [a, b, m] in [docs.each_ref(), [&docs[1], &docs[0], &docs[2]]] {
        let r = reconcile_documents(a, b, m).unwrap();
        let before = serde_json::to_value(&r).unwrap();
        if expected == 0 {
            assert_eq!(r.verdict, Verdict::Review);
            for mapping in r.mappings.iter().filter(|m| m.sources.len() > 1) {
                assert_eq!(mapping.status, MatchStatus::Ambiguous);
                assert!(mapping.selected.is_none());
            }
        }
        assert_eq!(Policy::Strict.decide(&r, [a, b, m]).exit_code, 1);
        for p in [Policy::StrictGraph, Policy::StrictAssembly] {
            let decision = p.decide(&r, [a, b, m]);
            assert_eq!(decision.exit_code, expected, "{decision:?}");
        }
        assert_eq!(before, serde_json::to_value(&r).unwrap());
    }
}

#[test]
fn same_build_declarations_are_compared_without_assigning_copies() {
    let mut docs = fixture();
    docs[2]["components"].as_array_mut().unwrap().reverse();
    docs[2]["dependencies"].as_array_mut().unwrap().reverse();
    check(&docs, 0);
    let parsed = Document::parse(&docs[0].to_string()).unwrap();
    assert!(
        !serde_json::to_string(&parsed)
            .unwrap()
            .contains("node_modules")
    );
}

#[test]
fn changing_a_dependency_or_provision_between_identical_packages_blocks() {
    let mut docs = fixture();
    docs[2] =
        serde_json::from_str(include_str!("../../../examples/phase22/redirected.json")).unwrap();
    check(&docs, 1);
    let mut docs = fixture();
    docs[2]["dependencies"]
        .as_array_mut()
        .unwrap()
        .last_mut()
        .unwrap()["provides"] = json!(["z"]);
    check(&docs, 1);
    let mut docs = fixture();
    docs[2]["components"][2]["properties"][0]["value"] = json!("node_modules/other");
    check(&docs, 1);
}

#[test]
fn unusable_installation_evidence_cannot_unlock_a_merge_even_when_copied() {
    let prop = |s: &str| json!({"name":"cdx:npm:package:path","value":s});
    let valid = prop("node_modules/format");
    for bad in [
        json!(null),
        json!([]),
        json!([valid, valid]),
        json!([prop("")]),
        json!([prop("../node_modules/a")]),
        json!([prop("/node_modules/a")]),
        json!([prop("C:/node_modules/a")]),
        json!([prop("node_modules/@scope")]),
        json!([prop("node_modules//a")]),
        json!([prop("node_modules/x/other/node_modules/a")]),
        json!([prop("packages/tool/node_modules/@org/alias")]),
    ] {
        let mut docs = fixture();
        for (i, j) in [(0, 0), (2, 2)] {
            docs[i]["components"][j]["properties"] = bad.clone();
        }
        check(&docs, 1);
    }
}

#[test]
fn require_a_versioned_npm_coordinate_and_preserve_raw_fields() {
    let mut docs = fixture();
    let copies = [(0, 0), (0, 1), (2, 2), (2, 3)];
    for (i, j) in copies {
        docs[i]["components"][j]["purl"] = json!("pkg:generic/format@1");
    }
    check(&docs, 1);
    for (i, j) in copies {
        docs[i]["components"][j]["purl"] = json!("pkg:npm/format");
    }
    // The explicit component version supplies the normalized version.
    check(&docs, 0);
    docs[2]["components"][2]["purl"] = json!("pkg:npm/format@1");
    check(&docs, 1);
    docs[2]["components"][2]["purl"] = json!("pkg:npm/format");
    for (i, j) in copies {
        docs[i]["components"][j]
            .as_object_mut()
            .unwrap()
            .remove("version");
    }
    check(&docs, 1);
}

#[test]
fn paths_do_not_resolve_ownership_across_inputs() {
    let mut docs = fixture();
    let second = docs[0]["components"].as_array_mut().unwrap().pop().unwrap();
    docs[0]["dependencies"].as_array_mut().unwrap().pop();
    docs[1]["components"].as_array_mut().unwrap().push(second);
    docs[1]["dependencies"]
        .as_array_mut()
        .unwrap()
        .push(json!({"ref":"nested","dependsOn":[]}));
    *docs[2]["dependencies"]
        .as_array_mut()
        .unwrap()
        .last_mut()
        .unwrap() = json!({"ref":"z","dependsOn":[]});
    check(&docs, 1);
}

#[test]
fn identical_contextual_root_is_safe_only_with_an_unchanged_graph() {
    let mut docs = fixture();
    for i in [0, 2] {
        docs[i]["metadata"]["component"]["purl"] = json!("pkg:npm/catalog");
    }
    let [a, b, m] = docs
        .each_ref()
        .map(|v| Document::parse(&v.to_string()).unwrap());
    let r = reconcile_documents(&a, &b, &m).unwrap();
    assert!(
        r.mappings
            .iter()
            .any(|x| x.status == MatchStatus::Contextual)
    );
    check(&docs, 0);
    let hint = sbomguard_core::MappingHint {
        source: sbomguard_core::report::Role::SourceA,
        source_pointer: "/metadata/component".into(),
        source_ref: "root".into(),
        merged_pointer: "/metadata/component".into(),
        merged_ref: "a".into(),
    };
    let supplied = sbomguard_core::reconcile_documents_with_hints(&a, &b, &m, &[hint]).unwrap();
    assert!(
        supplied
            .mappings
            .iter()
            .any(|x| x.status == MatchStatus::Supplied)
    );
    for p in [Policy::StrictGraph, Policy::StrictAssembly] {
        assert_eq!(p.decide(&supplied, [&a, &b, &m]).exit_code, 1);
    }
    docs[2]["metadata"]["component"]["purl"] = json!("pkg:npm/changed");
    check(&docs, 1);
}
