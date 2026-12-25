use sbomguard_core::{Document, Policy, Verdict, reconcile_documents, report::MatchStatus};
use serde_json::{Value, json};

fn base() -> [Value; 3] {
    [
        include_str!("../../../examples/phase13/a.json"),
        include_str!("../../../examples/phase13/b.json"),
        include_str!("../../../examples/phase13/merged.json"),
    ]
    .map(|s| serde_json::from_str(s).unwrap())
}

fn copies(enriched: bool) -> [Value; 3] {
    let [mut a, b, mut m] = base();
    for (doc, dep, u, v) in [
        (&mut a, "dep", "first", "second"),
        (&mut m, "x", "left", "right"),
    ] {
        doc["metadata"]["component"]["type"] = json!("file");
        for id in [u, v] {
            doc["components"].as_array_mut().unwrap().push(json!({"bom-ref":id,"type":"library","name":"example","version":"1.0","purl":"pkg:pypi/example@1.0"}));
        }
        doc["dependencies"]
            .as_array_mut()
            .unwrap()
            .retain(|row| row["ref"] != dep && row["ref"] != "root" && row["ref"] != "a");
        doc["dependencies"].as_array_mut().unwrap().extend([
            json!({"ref":dep,"dependsOn":[u,v]}),
            json!({"ref":u,"dependsOn":[]}),
            json!({"ref":v,"dependsOn":[]}),
        ]);
    }
    if enriched {
        m["metadata"]["component"]["version"] = json!("1.0");
        m["dependencies"]
            .as_array_mut()
            .unwrap()
            .push(json!({"ref":"a","dependsOn":["y"]}));
    }
    [a, b, m]
}

fn check(docs: [Value; 3], gain: bool, graph: u8, assembly: u8) {
    let parsed = docs.map(|v| Document::parse(&v.to_string()).unwrap());
    let [a, b, m] = parsed.each_ref();
    for triple in [[a, b, m], [b, a, m]] {
        let [x, y, z] = triple;
        let r = reconcile_documents(x, y, z).unwrap();
        assert_ne!(r.verdict, Verdict::Pass);
        let snapshot = serde_json::to_vec(&r).unwrap();
        for mapping in r.mappings.iter().filter(|q| q.sources.len() > 1) {
            assert_eq!(mapping.status, MatchStatus::Ambiguous);
            assert!(mapping.selected.is_none());
        }
        assert_eq!(
            r.findings.iter().filter(|f| f.code == "SG008").count(),
            usize::from(gain)
        );
        for (policy, expected) in [
            (Policy::Strict, 1),
            (Policy::StrictGraph, graph),
            (Policy::StrictAssembly, assembly),
        ] {
            let decision = policy.decide(&r, triple);
            assert_eq!(decision.exit_code, expected, "{decision:?}");
        }
        assert_eq!(snapshot, serde_json::to_vec(&r).unwrap());
    }
}

#[test]
fn interchangeable_declarations_do_not_assign_builds() {
    let [a, b, mut m] = copies(false);
    m["components"].as_array_mut().unwrap().reverse();
    m["dependencies"].as_array_mut().unwrap().reverse();
    check([a, b, m], false, 0, 0);
    check(copies(true), true, 1, 1);
}

#[test]
fn one_changed_copy_cannot_support_a_root_or_a_policy_exception() {
    for enriched in [false, true] {
        for mode in 0..6 {
            let [a, b, mut m] = copies(enriched);
            match mode {
                0 => m["dependencies"][2]["dependsOn"] = json!(["left"]),
                1 => m["dependencies"][3]["dependsOn"] = json!(["x"]),
                2 => m["dependencies"][3]["provides"] = json!([]),
                3 => m["dependencies"][3]["dependsOn"] = json!(["right"]),
                4 => m["components"][3]["version"] = json!("2"),
                _ => {
                    let mut extra = m["components"][3].clone();
                    extra["bom-ref"] = json!("another");
                    m["components"].as_array_mut().unwrap().push(extra);
                }
            }
            check([a, b, m], false, 1, 1);
        }
    }
}

#[test]
fn an_asymmetric_source_stays_ambiguous_even_if_copied_exactly() {
    let [mut a, b, mut m] = copies(false);
    a["dependencies"][0]["dependsOn"] = json!(["first"]);
    m["dependencies"][2]["dependsOn"] = json!(["left"]);
    check([a, b, m], false, 1, 1);
}

#[test]
fn other_ecosystems_do_not_inherit_the_python_exception() {
    let [mut a, b, mut m] = copies(false);
    for doc in [&mut a, &mut m] {
        for n in doc["components"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .filter(|n| n["name"] == "example")
        {
            n["purl"] = json!("pkg:generic/example@1.0");
        }
    }
    check([a, b, m], false, 1, 1);
}

fn detached() -> [Value; 3] {
    let [a, b, mut m] = base();
    let old = m["metadata"]["component"].take();
    m["components"].as_array_mut().unwrap().push(old);
    m["metadata"]["component"] = json!({"type":"application","name":"bundle","version":"1"});
    m["dependencies"][0]
        .as_object_mut()
        .unwrap()
        .remove("dependsOn");
    [a, b, m]
}

#[test]
fn only_assembly_accepts_flat_unreferenced_metadata_and_all_original_rows() {
    check(detached(), false, 1, 0);
    for n in 0..7 {
        let [a, b, mut m] = detached();
        match n {
            0 => {
                m["dependencies"].as_array_mut().unwrap().remove(0);
            }
            1 => m["dependencies"][1]["dependsOn"] = json!([]),
            2 => m["dependencies"][1]["dependsOn"] = json!(["x", "b"]),
            3 => m["metadata"]["component"]["name"] = json!("catalog"),
            4 => m["metadata"]["component"]["bom-ref"] = json!("orphan"),
            5 => m["dependencies"][0]["provides"] = json!([]),
            _ => {
                let child = m["components"].as_array_mut().unwrap().remove(0);
                m["metadata"]["component"]["components"] = json!([child]);
            }
        }
        check([a, b, m], false, 1, 1);
    }
}

#[test]
fn download_qualifiers_remain_part_of_the_package_key() {
    let [mut a, b, mut m] = base();
    for n in [&mut a["components"][0], &mut m["components"][2]] {
        n["purl"] = json!("pkg:npm/format@1.0.0");
    }
    a["components"].as_array_mut().unwrap().push(json!({"type":"library","name":"format","version":"1.0.0","bom-ref":"qualified","purl":"pkg:npm/format@1.0.0?download_url=https%3A%2F%2Fmirror.example%2Fa.tgz"}));
    a["dependencies"][0]["dependsOn"] = json!(["dep", "qualified"]);
    let [a, b, m] = [a, b, m].map(|v| Document::parse(&v.to_string()).unwrap());
    let r = reconcile_documents(&a, &b, &m).unwrap();
    assert!(r.findings.iter().any(|f| f.code == "SG003"));
    assert!(r.findings.iter().any(|f| f.code == "SG009"));
    assert_eq!(Policy::StrictAssembly.decide(&r, [&a, &b, &m]).exit_code, 1);
}
