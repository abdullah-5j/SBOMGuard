//! Batch adapter for the unmodified RC9 core. One input triple per line.
use sbomguard_core::{Document, Policy, reconcile_documents};
use serde::Serialize;
use std::{
    fs,
    io::{self, BufRead, Write},
};

#[derive(Serialize)]
struct Output {
    report: sbomguard_core::Reconciliation,
    decisions: [sbomguard_core::Decision; 4],
}

fn verify(row: &str) -> Result<Output, String> {
    let files: [String; 3] = serde_json::from_str(row).map_err(|e| e.to_string())?;
    let parse = |p: &str| Document::parse(&fs::read_to_string(p).map_err(|e| e.to_string())?);
    let docs = [parse(&files[0])?, parse(&files[1])?, parse(&files[2])?];
    let report = reconcile_documents(&docs[0], &docs[1], &docs[2])?;
    let decisions = [
        Policy::Default,
        Policy::Strict,
        Policy::StrictGraph,
        Policy::StrictAssembly,
    ]
    .map(|p| p.decide(&report, docs.each_ref()));
    Ok(Output { report, decisions })
}

fn main() {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for row in io::stdin().lock().lines() {
        match verify(&row.unwrap()) {
            Ok(record) => serde_json::to_writer(&mut out, &record).unwrap(),
            Err(e) => serde_json::to_writer(&mut out, &serde_json::json!({"error":e})).unwrap(),
        }
        writeln!(out).unwrap();
        out.flush().unwrap();
    }
}
