//! Replay source/merged triples in process with all four exit policies.
//! Build as a temporary sbomguard-core example in each frozen checkout.
use sbomguard_core::{Document, Policy, reconcile_documents};
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, BufRead},
};

fn check(paths: [&str; 3]) -> Result<Value, String> {
    let parse = |p: &str| Document::parse(&fs::read_to_string(p).unwrap());
    let docs = [parse(paths[0])?, parse(paths[1])?, parse(paths[2])?];
    let r = reconcile_documents(&docs[0], &docs[1], &docs[2])?;
    let decisions = [
        Policy::Default,
        Policy::Strict,
        Policy::StrictGraph,
        Policy::StrictAssembly,
    ]
    .map(|p| p.decide(&r, docs.each_ref()));
    let exits = decisions.each_ref().map(|d| d.exit_code);
    let reasons = decisions.each_ref().map(|d| d.reason);
    let mut paths = Vec::new();
    let mut findings = Vec::new();
    let mut structural = Vec::new();
    for d in &r.findings {
        let item = &d.finding;
        if matches!(d.code, "SG010" | "SG011" | "SG012" | "SG013") {
            structural.push(json!({"code":d.code, "finding":item, "level":d.level}));
        }
        findings.push((d.code, d.module));
    }
    // Retain a compact digest of all pre-existing evidence, excluding version and verdict.
    use std::hash::{DefaultHasher, Hasher};
    let mut h = DefaultHasher::new();
    for d in &r.findings {
        let kind = serde_json::to_value(&d.finding).unwrap();
        if matches!(d.code, "SG008" | "SG009") {
            paths.push((d.module, d.code, kind["details"]["to"]["purl"].clone()));
        }
        if !matches!(d.code, "SG010" | "SG011" | "SG012") || kind["kind"] == "provides_changed" {
            h.write(
                &serde_json::to_vec(&(
                    &d.finding,
                    d.module,
                    &d.before,
                    &d.after,
                    &d.other_source_path,
                ))
                .unwrap(),
            );
        }
    }
    h.write(
        &serde_json::to_vec(&(
            &r.mappings,
            &r.coverage,
            &r.relationships,
            &r.skipped_links,
            &r.modules,
            &r.coordinate_changes,
        ))
        .unwrap(),
    );
    Ok(
        json!({"verdict":r.verdict,"policies":exits,"reasons":reasons,"paths":paths,
               "findings":findings,"structural":structural,"evidence":format!("{:016x}",h.finish())}),
    )
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let paths: [String; 3] = serde_json::from_str(&line).unwrap();
        let p = paths.each_ref().map(String::as_str);
        println!("{}", check(p).unwrap_or_else(|e| json!({"error":e})));
    }
}
