use serde_json::{Value, json};
use std::{
    fs,
    io::{self, BufRead},
};
fn compare(paths: [String; 3]) -> Result<Value, String> {
    let data = paths.map(|p| fs::read_to_string(p).unwrap());
    macro_rules! run {
        ($lib:ident) => {{
            use $lib::{Document, Policy, reconcile_documents};
            let docs = [
                Document::parse(&data[0])?,
                Document::parse(&data[1])?,
                Document::parse(&data[2])?,
            ];
            let [a, b, m] = docs.each_ref();
            let r = reconcile_documents(a, b, m)?;
            let decisions = [
                Policy::Default,
                Policy::Strict,
                Policy::StrictGraph,
                Policy::StrictAssembly,
            ]
            .map(|policy| policy.decide(&r, docs.each_ref()));
            let exits = decisions.each_ref().map(|d| d.exit_code);
            (r, exits, decisions)
        }};
    }
    let (before, old, _) = run!(rc9);
    let (after, new, decisions) = run!(rc10);
    let a = serde_json::to_vec(&before).unwrap();
    let b = serde_json::to_vec(&after).unwrap();
    let equal = a == b;
    if !equal {
        assert_eq!(
            serde_json::to_vec(&before.mappings).unwrap(),
            serde_json::to_vec(&after.mappings).unwrap(),
            "mapping drift"
        );
    }
    let paths = after
        .findings
        .iter()
        .filter(|f| matches!(f.code, "SG008" | "SG009"))
        .map(|f| {
            let v = serde_json::to_value(&f.finding).unwrap();
            json!([f.module, f.code, v["details"]["to"]["purl"]])
        })
        .collect::<Vec<_>>();
    let mut row =
        json!({"before":old,"after":new,"equal":equal,"verdict":after.verdict,"paths":paths});
    if old != new {
        row["reason"] = json!([decisions[2].reason, decisions[3].reason]);
    }
    if !equal {
        row["report"] = serde_json::from_slice(&b).unwrap();
        row["original"] = serde_json::from_slice(&a).unwrap();
    }
    Ok(row)
}
fn main() {
    for line in io::stdin().lock().lines() {
        let paths = serde_json::from_str(&line.unwrap()).unwrap();
        println!("{}", compare(paths).unwrap());
    }
}
