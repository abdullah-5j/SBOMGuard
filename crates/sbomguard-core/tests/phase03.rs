use sbomguard_core::{Document, Finding, Resolution, Verdict, verify, verify_documents};
use serde_json::{Value, json};

fn inventory(nodes: Vec<Value>) -> Value {
    json!({"bomFormat":"CycloneDX","specVersion":"1.6","components":nodes})
}
fn lib(name: &str, id: &str) -> Value {
    json!({"name":name,"type":"library","version":"1","bom-ref":id})
}
fn other() -> Value {
    lib("independent", "other")
}
fn parse(v: Value) -> Document {
    Document::parse(&v.to_string()).unwrap()
}

#[test]
fn optional_fields_stay_optional() {
    let doc = parse(inventory(vec![json!({"type":"file","name":"NOTICE"})]));
    assert!(doc.root().is_none());
    assert!(doc.dependencies().is_none());
    let node = &doc.occurrences()[0];
    assert_eq!(doc.version, 1);
    assert!(
        node.bom_ref.is_none() && node.package.version.is_none() && node.package.purl.is_none()
    );
    assert_eq!(node.pointer, "/components/0");
}
#[test]
fn structured_locations_for_nested_components_and_services() {
    let doc = parse(
        json!({"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{
        "type":"application","name":"app","components":[lib("child","c")] }},
        "services":[{"name":"api","services":[{"name":"db","bom-ref":"s"}]}],
        "dependencies":[{"ref":"c","dependsOn":["s"]},{"ref":"s","provides":["c"]}]}),
    );
    let Resolution::Unique(c) = doc.resolve("c") else {
        panic!()
    };
    assert_eq!(c.parent.as_deref(), Some("/metadata/component"));
    let Resolution::Unique(s) = doc.resolve("s") else {
        panic!()
    };
    assert_eq!(s.pointer, "/services/0/services/0");
    assert!(doc.reference_findings().is_empty());
    let rows = doc.dependencies().unwrap();
    assert_eq!(rows[0].source.pointer, "/dependencies/0/ref");
    assert_eq!(
        rows[0].depends_on.as_ref().unwrap()[0].pointer,
        "/dependencies/0/dependsOn/0"
    );
    assert_eq!(
        rows[1].provides.as_ref().unwrap()[0].pointer,
        "/dependencies/1/provides/0"
    );
}
#[test]
fn missing_and_explicit_empty_link_lists_differ() {
    let mut d = inventory(vec![lib("first", "a"), other()]);
    d["dependencies"] = json!([{"ref":"a"},{"ref":"other","dependsOn":[]}]);
    let doc = parse(d);
    let rows = doc.dependencies().unwrap();
    assert_eq!(rows[1].depends_on.as_ref().unwrap().len(), 0);
    assert!(rows[0].depends_on.is_none());
}
#[test]
fn cross_kind_collisions_and_dangling_provides() {
    let mut d = inventory(vec![lib("first", "shared")]);
    d["services"] = json!([{"name":"api","bom-ref":"shared"}]);
    d["dependencies"] = json!([{"ref":"shared","provides":["absent"]}]);
    let doc = parse(d);
    assert!(matches!(doc.resolve("shared"),Resolution::Ambiguous(n) if n.len()==2));
    assert!(matches!(doc.resolve("absent"), Resolution::Unknown));
    let issues = doc.reference_findings();
    assert!(
        matches!(&issues[0],Finding::Duplicate{paths,..} if paths==&["/components/0/bom-ref","/services/0/bom-ref"])
    );
    assert!(matches!(&issues[1],Finding::Dangling{path,..} if path=="/dependencies/0/provides/0"));
}
#[test]
fn document_local_references_can_repeat_across_files() {
    let a = inventory(vec![lib("foo", "local")]);
    let b = inventory(vec![lib("bar", "local")]);
    let m = inventory(vec![lib("foo", "new1"), lib("bar", "new2")]);
    let r = verify_documents(&parse(a), &parse(b), &parse(m)).unwrap();
    assert_eq!(r.verdict(), Verdict::Pass);
}
#[test]
fn canonical_qualifiers_preserve_raw_values_and_version() {
    let mut a = lib("foo", "a");
    a["purl"] = json!("pkg:generic/foo@1?os=win&arch=x64");
    a.as_object_mut().unwrap().remove("version");
    let mut b = lib("foo", "b");
    b["purl"] = json!("pkg:generic/foo?arch=x64&os=win");
    let doc = parse(inventory(vec![a, b]));
    let n = doc.occurrences();
    assert_eq!(n[0].package, n[1].package);
    assert_ne!(n[0].raw_purl, n[1].raw_purl);
    assert_eq!(n[0].package.version.as_deref(), Some("1"));
    assert!(n[0].declared_version.is_none());
}
#[test]
fn purl_qualifier_and_group_distinctions_survive() {
    let mut a = lib("foo", "ref1");
    a["purl"] = json!("pkg:generic/foo@1?arch=x64");
    let mut b = a.clone();
    b["purl"] = json!("pkg:generic/foo@1?arch=arm64");
    let mut c = a.clone();
    c["group"] = json!("another");
    let doc = parse(inventory(vec![a, b, c]));
    assert_ne!(doc.occurrences()[0].package, doc.occurrences()[1].package);
    assert_ne!(doc.occurrences()[0].package, doc.occurrences()[2].package);
}
fn build(id: &str, digit: &str) -> Value {
    let mut node = lib("runtime", id);
    node["purl"] = json!("pkg:generic/runtime@1");
    node["hashes"] = json!([{"alg":"SHA-256","content":digit.repeat(64)}]);
    node
}
#[test]
fn distinct_hashes_separate_builds_and_hex_case_normalizes() {
    let a = build("one", "a");
    let b = build("two", "b");
    let expected = parse(inventory(vec![a, b]));
    let independent = parse(inventory(vec![other()]));
    let same = parse(inventory(vec![build("1", "B"), build("2", "A"), other()]));
    assert_eq!(
        verify_documents(&expected, &independent, &same)
            .unwrap()
            .verdict(),
        Verdict::Pass
    );
    let missing = parse(inventory(vec![build("1", "A"), other()]));
    assert!(
        matches!(verify_documents(&expected,&independent,&missing).unwrap().findings.as_slice(),
        [Finding::Missing(p)] if p.hashes.first().unwrap().value=="b".repeat(64))
    );
}
#[test]
fn partial_build_identity_stops_comparison_instead_of_guessing() {
    let mut input = build("local", "a");
    input.as_object_mut().unwrap().remove("hashes");
    let a = inventory(vec![input]);
    let m = inventory(vec![build("one", "a"), build("two", "b"), other()]);
    let b = inventory(vec![other()]);
    let r = verify(&a.to_string(), &b.to_string(), &m.to_string()).unwrap();
    assert_eq!(r.verdict(), Verdict::Review);
    assert!(!r.edges_checked);
    assert_eq!(r.findings[0].code(), "SG007");
    assert!(
        matches!(&r.findings[0],Finding::Ambiguous{candidates,..} if candidates==&["/components/0","/components/1"])
    );
}
#[test]
fn repeated_occurrences_within_one_source_need_review() {
    let a = parse(inventory(vec![lib("x", "x"), lib("x", "y")]));
    let b = parse(inventory(vec![other()]));
    let m = parse(inventory(vec![lib("x", "xy"), other()]));
    assert_eq!(
        verify_documents(&a, &b, &m).unwrap().verdict(),
        Verdict::Review
    );
}
#[test]
fn name_only_identity_is_inconclusive() {
    let node = json!({"name":"file","type":"file"});
    let a = parse(inventory(vec![node.clone()]));
    let b = parse(inventory(vec![other()]));
    let m = parse(inventory(vec![node, other()]));
    assert_eq!(
        verify_documents(&a, &b, &m).unwrap().verdict(),
        Verdict::Review
    );
}
#[test]
fn provides_is_not_a_dependency() {
    let mut a = inventory(vec![lib("foo", "a"), lib("bar", "b")]);
    a["dependencies"] = json!([{"ref":"a","provides":["b"]}]);
    let mut m = inventory(vec![lib("foo", "a"), lib("bar", "b"), other()]);
    m["dependencies"] = json!([{"ref":"a","dependsOn":["b"]}]);
    let r = verify_documents(&parse(a), &parse(inventory(vec![other()])), &parse(m)).unwrap();
    assert_eq!(
        r.findings.iter().map(Finding::code).collect::<Vec<_>>(),
        ["SG011", "SG006"]
    );
}
#[test]
fn malformed_fields_have_paths() {
    for (key, value) in [
        ("type", json!("unknown")),
        ("name", json!(false)),
        ("bom-ref", json!("")),
        ("version", Value::Null),
        ("purl", json!("not-a-purl")),
        ("group", json!(3)),
        ("hashes", json!([{"alg":"SHA-256","content":"xyz"}])),
    ] {
        let mut c = lib("x", "r");
        c[key] = value;
        let err = Document::parse(&inventory(vec![c]).to_string()).unwrap_err();
        assert!(err.contains(&format!("/components/0/{key}")), "{err}");
    }
}
#[test]
fn invalid_dependency_targets_are_located() {
    for ids in [json!(["r", "r"]), json!(["r", ""]), json!(["r", false])] {
        let mut v = inventory(vec![lib("x", "r")]);
        v["dependencies"] = json!([{"ref":"r","dependsOn":ids}]);
        let e = Document::parse(&v.to_string()).unwrap_err();
        assert!(e.contains("/dependencies/0/dependsOn/1"), "{e}");
    }
}
#[test]
fn bom_prefix_accepted_but_trailing_data_rejected() {
    let s = inventory(vec![other()]).to_string();
    assert!(Document::parse(&format!("\u{feff}{s}")).is_ok());
    assert!(Document::parse(&format!("{s} []")).is_err());
    let mut v = inventory(vec![]);
    v["version"] = json!(0);
    assert!(Document::parse(&v.to_string()).is_err());
}

#[test]
fn omitted_url_version_is_review_not_a_missing_package() {
    let mut x = lib("x", "x");
    x["purl"] = json!("pkg:generic/x@1?arch=arm");
    let a = parse(inventory(vec![x.clone()]));
    let b = parse(inventory(vec![other()]));
    x.as_object_mut().unwrap().remove("version");
    x["purl"] = json!("pkg:generic/x?arch=arm");
    let m = parse(inventory(vec![x, other()]));
    assert_eq!(
        verify_documents(&a, &b, &m).unwrap().verdict(),
        Verdict::Review
    );
}

#[test]
fn disagreement_between_declared_and_package_version_needs_review() {
    let mut c = lib("widget", "w");
    c["purl"] = json!("pkg:generic/widget@2");
    let a = parse(inventory(vec![c.clone()]));
    let b = parse(inventory(vec![other()]));
    let m = parse(inventory(vec![c, other()]));
    let report = verify_documents(&a, &b, &m).unwrap();
    assert_eq!(report.verdict(), Verdict::Review);
    assert_eq!(report.findings[0].code(), "SG007");
}

#[test]
fn digest_evidence_must_agree_with_itself() {
    let mut short = build("one", "a");
    short["hashes"][0]["content"] = json!("a".repeat(32));
    let mut conflict = build("one", "a");
    conflict["hashes"]
        .as_array_mut()
        .unwrap()
        .push(build("two", "b")["hashes"][0].clone());
    for c in [short, conflict] {
        let a = parse(inventory(vec![c.clone()]));
        let b = parse(inventory(vec![other()]));
        let m = parse(inventory(vec![c, other()]));
        assert!(a.occurrences()[0].package.identity_issue().is_some());
        assert_eq!(
            verify_documents(&a, &b, &m).unwrap().verdict(),
            Verdict::Review
        );
    }
}

#[test]
fn unversioned_purl_alone_cannot_identify_a_build() {
    let c = json!({"type":"library","name":"runtime","purl":"pkg:generic/runtime"});
    let a = parse(inventory(vec![c.clone()]));
    let b = parse(inventory(vec![other()]));
    let m = parse(inventory(vec![c, other()]));
    let r = verify_documents(&a, &b, &m).unwrap();
    assert_eq!(r.verdict(), Verdict::Review);
    assert!(!r.edges_checked);
}

#[test]
fn additional_build_can_also_match_an_unhashed_source() {
    let mut partial = build("one", "a");
    partial.as_object_mut().unwrap().remove("hashes");
    let a = parse(inventory(vec![partial.clone()]));
    let b = parse(inventory(vec![other()]));
    let out = parse(inventory(vec![partial, build("two", "a"), other()]));
    let report = verify_documents(&a, &b, &out).unwrap();
    assert!(!report.edges_checked);
    assert!(
        matches!(&report.findings[..], [Finding::Ambiguous { candidates,.. }] if candidates.len()==2)
    );
}
