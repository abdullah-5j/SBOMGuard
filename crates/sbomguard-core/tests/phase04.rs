use sbomguard_core::{
    Finding, Verdict, reconcile,
    report::{Change, Confidence, CoverageStatus, Link, MatchStatus, Relation, Role},
};
use serde_json::{Value, json};
use std::{fs, path::Path};

const A: &str = include_str!("../../../examples/phase04/a.json");
const B: &str = include_str!("../../../examples/phase04/b.json");
const MERGED: &str = include_str!("../../../examples/phase04/merged.json");

fn parse(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}
fn read(name: &str) -> String {
    fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name),
    )
    .unwrap()
}
fn origin(docs: &[Value; 3], role: Role) -> &Value {
    &docs[match role {
        Role::SourceA => 0,
        Role::SourceB => 1,
        Role::Merged => 2,
    }]
}
fn validate_link(docs: &[Value; 3], link: &Link) {
    let doc = origin(docs, link.document);
    for endpoint in [&link.from, &link.to] {
        let node = doc.pointer(&endpoint.definition).unwrap();
        assert_eq!(node["bom-ref"], endpoint.bom_ref);
        assert_eq!(node["name"], endpoint.name);
        assert_eq!(*doc.pointer(&endpoint.reference).unwrap(), endpoint.bom_ref);
    }
    let row = link.from.reference.strip_suffix("/ref").unwrap();
    let rel = match link.relation {
        Relation::DependsOn => "dependsOn",
        Relation::Provides => "provides",
    };
    assert!(link.to.reference.starts_with(&format!("{row}/{rel}/")));
}

#[test]
fn every_reported_location_round_trips_in_the_frozen_matrix() {
    let mut checked = 0;
    for case in [
        "fanout",
        "nested",
        "reuse-id",
        "same-ref",
        "separate",
        "shared-child",
        "shared-root",
        "versions",
        "control",
    ] {
        let (a, b, out) = if case == "control" {
            (
                read("control/a.json"),
                read("control/b.json"),
                "control".into(),
            )
        } else {
            (
                read(&format!("inputs/{case}/a.cdx.json")),
                read(&format!("inputs/{case}/b.cdx.json")),
                format!("out/{case}"),
            )
        };
        let folder = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(&out);
        for file in fs::read_dir(folder).unwrap() {
            let name = file.unwrap().file_name().into_string().unwrap();
            if !name.ends_with("-ab.json") && !name.ends_with("-ba.json") {
                continue;
            }
            let m = read(&format!("{out}/{name}"));
            let report = reconcile(&a, &b, &m).unwrap();
            let docs = [parse(&a), parse(&b), parse(&m)];
            let mut source_count = 0;
            for mapping in &report.mappings {
                source_count += mapping.sources.len();
                for loc in mapping.sources.iter().chain(&mapping.candidates) {
                    let node = origin(&docs, loc.document).pointer(&loc.pointer).unwrap();
                    assert_eq!(node["name"], loc.package.name);
                    assert_eq!(node["bom-ref"].as_str(), loc.bom_ref.as_deref());
                }
            }
            assert!(source_count >= 2);
            assert_eq!(
                report.edges_checked,
                report.coverage.status == CoverageStatus::Complete
            );
            assert_eq!(
                report.relationships.is_none(),
                report.coverage.status == CoverageStatus::Withheld
            );
            for link in &report.skipped_links {
                let doc = origin(&docs, link.document);
                for endpoint in [&link.from, &link.to] {
                    assert_eq!(
                        doc.pointer(&endpoint.pointer).unwrap().as_str(),
                        Some(endpoint.id.as_str())
                    );
                }
            }
            if let Some(rows) = &report.relationships {
                let mut links = 0;
                for row in rows {
                    for link in row.before.iter().chain(&row.after) {
                        validate_link(&docs, link);
                        links += 1;
                    }
                }
                let declared: usize = docs
                    .iter()
                    .flat_map(|d| d["dependencies"].as_array().unwrap())
                    .map(|row| {
                        ["dependsOn", "provides"]
                            .iter()
                            .map(|field| row[*field].as_array().map_or(0, Vec::len))
                            .sum::<usize>()
                    })
                    .sum();
                assert_eq!(links, report.coverage.checked);
                assert_eq!(links + report.skipped_links.len(), declared);
                assert_eq!(report.coverage.total, declared);
            }
            for d in &report.findings {
                for link in d.before.iter().chain(&d.after) {
                    validate_link(&docs, link);
                }
                if let Finding::Duplicate { id, paths } = &d.finding {
                    for path in paths {
                        assert_eq!(docs[2].pointer(path).unwrap().as_str(), Some(id.as_str()));
                    }
                }
            }
            checked += 1;
        }
    }
    assert_eq!(checked, 118);
}

#[test]
fn redirect_preserves_both_local_namespaces_even_when_sources_swap() {
    let a = read("inputs/reuse-id/a.cdx.json");
    let b = read("inputs/reuse-id/b.cdx.json");
    let m = read("out/reuse-id/asm-flat-ab.json");
    for (left, right, role) in [(&a, &b, Role::SourceA), (&b, &a, Role::SourceB)] {
        let r = reconcile(left, right, &m).unwrap();
        let d = &r.findings[0];
        assert_eq!(d.confidence, Confidence::Inferred);
        assert_eq!(d.before[0].document, role);
        assert_eq!(d.before[0].to.bom_ref, "dep");
        assert_eq!(d.before[0].to.name, "util-a");
        assert_eq!(d.after[0].document, Role::Merged);
        assert_eq!(d.after[0].to.name, "util-b");
        assert_eq!(d.after[0].to.reference, "/dependencies/0/dependsOn/0");
        assert_eq!(
            r.modules
                .iter()
                .filter(|m| m.skipped_reason.is_some())
                .count(),
            1
        );
        assert!(
            r.modules
                .iter()
                .any(|m| m.document != role && m.skipped_reason.is_none())
        );
    }
}

#[test]
fn identical_package_edges_can_hide_a_lost_and_gained_route() {
    let r = reconcile(A, B, MERGED).unwrap();
    assert_eq!(r.verdict, Verdict::Review);
    assert!(
        r.relationships
            .unwrap()
            .iter()
            .all(|row| row.change == Change::Preserved)
    );
    let shared = r
        .mappings
        .iter()
        .find(|m| m.status == MatchStatus::Shared)
        .unwrap();
    assert_eq!((shared.sources.len(), shared.candidates.len()), (2, 2));
    let [gain, loss] = r.findings.as_slice() else {
        panic!()
    };
    assert_eq!((gain.code, gain.module), ("SG008", Some(Role::SourceB)));
    assert_eq!((loss.code, loss.module), ("SG009", Some(Role::SourceA)));
    assert!(gain.before.is_empty() && loss.after.is_empty());
    for path in [&gain.after, &loss.before] {
        assert_eq!(path.len(), 2);
        assert_eq!(path[0].to.bom_ref, path[1].from.bom_ref);
        assert_eq!(path[1].to.name, "receipt");
    }
    assert_eq!(gain.after[0].to.bom_ref, "tx-2");
    assert_eq!(loss.before[0].to.bom_ref, "tx");
    assert_eq!(r.modules[0].reachable_before, Some(1));
    assert_eq!(r.modules[0].reachable_after, Some(2));
}

#[test]
fn restoring_transport_ownership_clears_both_reviews() {
    let mut m = parse(MERGED);
    m["dependencies"][2]["dependsOn"] = json!(["receipt"]);
    m["dependencies"][3]["dependsOn"] = json!([]);
    let r = reconcile(A, B, &m.to_string()).unwrap();
    assert_eq!(r.verdict, Verdict::Pass);
    assert!(r.modules.iter().all(|m| m.skipped_reason.is_none()));
}

#[test]
fn shortest_witness_walks_real_ids_and_terminates_on_cycles() {
    let mut a = parse(A);
    let mut m = parse(MERGED);
    for doc in [&mut a, &mut m] {
        doc["components"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type":"library","name":"adapter","version":"1","bom-ref":"adapter"}));
    }
    a["dependencies"][1]["dependsOn"] = json!(["adapter", "receipt"]);
    a["dependencies"]
        .as_array_mut()
        .unwrap()
        .push(json!({"ref":"adapter","dependsOn":["tx","receipt"]}));
    m["dependencies"][3]["dependsOn"] = json!(["adapter", "receipt"]);
    m["dependencies"]
        .as_array_mut()
        .unwrap()
        .push(json!({"ref":"adapter","dependsOn":["tx-2","receipt"]}));
    let r = reconcile(&a.to_string(), B, &m.to_string()).unwrap();
    let route = r
        .findings
        .iter()
        .find(|d| d.after.last().is_some_and(|l| l.to.name == "receipt"))
        .unwrap();
    assert_eq!(route.after.len(), 2);
    assert_eq!(route.after[1].to.reference, "/dependencies/3/dependsOn/1");
}

#[test]
fn exempt_root_links_and_provides_do_not_extend_reachability() {
    let mut b = parse(B);
    let mut m = parse(MERGED);
    b["dependencies"][0]["provides"] = json!(["tx"]);
    m["dependencies"][0]["dependsOn"] = json!(["tx-1", "catalog"]);
    m["dependencies"][1]["provides"] = json!(["tx-2"]);
    m["dependencies"][2]["dependsOn"] = json!(["receipt"]);
    m["dependencies"][3]["dependsOn"] = json!([]);
    let r = reconcile(A, &b.to_string(), &m.to_string()).unwrap();
    assert_eq!(r.verdict, Verdict::Pass);
    let links = r.relationships.unwrap();
    assert_eq!(
        links.iter().filter(|e| e.change == Change::Exempt).count(),
        1
    );
    assert_eq!(
        links
            .iter()
            .filter(|e| e.after[0].relation == Relation::Provides)
            .count(),
        1
    );
    m["dependencies"][1]
        .as_object_mut()
        .unwrap()
        .remove("provides");
    let r = reconcile(A, &b.to_string(), &m.to_string()).unwrap();
    assert_eq!(r.findings[0].code, "SG011");
    assert_eq!(
        r.findings[0].before[0].to.reference,
        "/dependencies/0/provides/0"
    );
}

#[test]
fn dangling_reference_has_a_pointer_and_no_speculative_links() {
    let mut m = parse(MERGED);
    m["dependencies"][0]["dependsOn"] = json!(["missing"]);
    let r = reconcile(A, B, &m.to_string()).unwrap();
    assert_eq!(r.coverage.status, CoverageStatus::Partial);
    assert!(
        r.relationships
            .unwrap()
            .iter()
            .all(|row| row.change == Change::Preserved)
    );
    assert_eq!(r.skipped_links.len(), 2);
    assert!(
        r.modules
            .iter()
            .any(|m| m.document == Role::SourceA && m.skipped_reason.is_some())
    );
    assert!(
        r.modules
            .iter()
            .any(|m| m.document == Role::SourceB && m.skipped_reason.is_none())
    );
    let d = &r.findings[0];
    assert!(
        matches!(&d.finding, Finding::Dangling{path,..} if path=="/dependencies/0/dependsOn/0")
    );
    assert!(d.before.is_empty() && d.after.is_empty());
}

#[test]
fn mapping_explains_missing_and_ambiguous_candidates() {
    let mut m = parse(MERGED);
    m["components"][4]["version"] = json!("2");
    let r = reconcile(A, B, &m.to_string()).unwrap();
    let d = &r.findings[0];
    assert_eq!(d.code, "SG003");
    let map = &r.mappings[d.mapping.unwrap()];
    assert_eq!(map.status, MatchStatus::Missing);
    assert_eq!(map.sources[0].pointer, "/components/1");
    assert!(map.candidates.is_empty());
    let r = reconcile(
        include_str!("../../../examples/phase03/a.json"),
        include_str!("../../../examples/phase03/b.json"),
        include_str!("../../../examples/phase03/merged.json"),
    )
    .unwrap();
    let d = &r.findings[0];
    assert_eq!(d.confidence, Confidence::Unresolved);
    let map = &r.mappings[d.mapping.unwrap()];
    assert_eq!(map.status, MatchStatus::Ambiguous);
    assert_ne!(
        map.candidates[0].package.hashes,
        map.candidates[1].package.hashes
    );
    assert!(r.relationships.is_none());
}

#[test]
fn shared_source_declarations_survive_consolidation_and_rootless_inputs_are_explicit() {
    let doc = r#"{"bomFormat":"CycloneDX","specVersion":"1.6","services":[{"name":"a","version":"1","bom-ref":"a"},{"name":"b","version":"1","bom-ref":"b"}],"dependencies":[{"ref":"a","dependsOn":["b"]}]}"#;
    let r = reconcile(doc, doc, doc).unwrap();
    assert_eq!(r.verdict, Verdict::Pass);
    assert!(
        r.modules
            .iter()
            .all(|m| m.skipped_reason.is_some() && m.reachable_before.is_none())
    );
    let links = r.relationships.unwrap();
    assert_eq!((links[0].before.len(), links[0].after.len()), (2, 1));
}

#[test]
fn root_self_dependency_is_not_an_assembly_exemption() {
    let mut m = parse(MERGED);
    m["dependencies"][0]["dependsOn"] = json!(["tx-1", "checkout"]);
    let r = reconcile(A, B, &m.to_string()).unwrap();
    assert_eq!(r.findings[0].code, "SG006");
    assert_eq!(r.findings[0].after[0].to.bom_ref, "checkout");
}
