use std::process::Command;

#[test]
fn assembly_is_explicit_and_mutually_exclusive() {
    for (args, code) in [
        (vec!["--strict=assembly", "--json"], 0),
        (vec!["--strict=assembly", "--strict=graph"], 2),
        (vec!["--strict", "--strict=assembly"], 2),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_sbomguard"))
            .current_dir(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../examples/phase13"
            ))
            .args(["verify", "a.json", "b.json", "merged.json"])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code));
        if code == 0 {
            let j: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(j["decision"]["policy"], "strict_assembly");
            assert_eq!(j["verdict"], "Review");
        }
    }
}
