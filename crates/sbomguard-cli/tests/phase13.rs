use std::process::Command;

fn run(name: &str, flags: &[&str]) -> (i32, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_sbomguard"))
        .current_dir(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../examples/phase13"
        ))
        .args(["verify", "a.json", "b.json", name])
        .args(flags)
        .output()
        .unwrap();
    (
        output.status.code().unwrap(),
        String::from_utf8(output.stdout).unwrap(),
    )
}

#[test]
fn opt_in_policy_is_visible_and_preserves_identity_findings() {
    let (old, strict) = run("merged.json", &["--strict", "--json"]);
    let (new, graph) = run("merged.json", &["--strict=graph", "--json"]);
    assert_eq!((old, new), (1, 0));
    let a: serde_json::Value = serde_json::from_str(&strict).unwrap();
    let b: serde_json::Value = serde_json::from_str(&graph).unwrap();
    for field in ["findings", "mappings", "coverage", "modules", "verdict"] {
        assert_eq!(a[field], b[field]);
    }
    assert_eq!(b["verdict"], "Review");
    assert_eq!(b["decision"]["policy"], "strict_graph");
    assert_eq!(b["decision"]["exit_code"], 0);
    for flag in [vec!["--strict=graph"], vec!["--strict=graph", "--html"]] {
        let (code, text) = run("merged.json", &flag);
        assert_eq!(code, 0);
        assert!(
            text.contains("Strict graph") && text.contains("Build identity remains under review")
        );
        assert_eq!(run("changed.json", &flag).0, 1);
    }
}

#[test]
fn strict_modes_are_mutually_exclusive() {
    for flags in [
        ["--strict", "--strict=graph"],
        ["--strict=graph", "--strict"],
        ["--strict=graph", "--strict=graph"],
        ["--strict=guess", "--json"],
    ] {
        assert_eq!(run("merged.json", &flags).0, 2);
    }
}
