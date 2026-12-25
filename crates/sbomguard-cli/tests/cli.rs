use std::{path::Path, process::Command};

fn call(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_sbomguard"))
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures"))
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

#[test]
fn declaration_diagnostics_reach_inspect_verify_and_html() {
    let a = "../../examples/phase21/a.json";
    let b = "../../examples/phase21/b.json";
    let m = "../../examples/phase21/merged.json";
    let (exit, out, _) = call(&["inspect", m, "--json"]);
    assert_eq!(exit, 1);
    let doc: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(doc["report_version"], 5);
    assert_eq!(doc["dependencies"].as_array().unwrap().len(), 4);
    let issues = doc["reference_findings"].as_array().unwrap();
    assert_eq!(issues.len(), 3);
    let target = issues.iter().find(|i| i["code"] == "SG012").unwrap();
    assert_eq!(target["target"], "y");
    assert_eq!(target["relation"], "dependsOn");
    assert_eq!(target["paths"][1], "/dependencies/3/dependsOn/1");

    for output in ["--json", "--html", ""] {
        let mut args = vec!["verify", a, b, m];
        if !output.is_empty() {
            args.push(output);
        }
        let (status, body, _) = call(&args);
        assert_eq!(status, 1);
        for expected in ["SG010", "SG011", "SG012", "/dependencies/3/dependsOn/1"] {
            assert!(body.contains(expected), "{output} missing {expected}");
        }
        if output == "--json" {
            let report: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(report["verdict"], "Inconsistent");
            assert_eq!(report["edges_checked"], true);
            assert_eq!(report["findings"].as_array().unwrap().len(), 3);
        }
    }
}

#[test]
fn clean_exit() {
    let (code, out, _) = call(&[
        "verify",
        "inputs/reuse-id/a.cdx.json",
        "inputs/reuse-id/b.cdx.json",
        "out/reuse-id/cdx-hier-ab.json",
    ]);
    assert_eq!(code, 0);
    assert!(out.starts_with("Pass"));
}

#[test]
fn redirected_dependency_reports_both_utilities() {
    let (code, out, _) = call(&[
        "verify",
        "inputs/reuse-id/a.cdx.json",
        "inputs/reuse-id/b.cdx.json",
        "out/reuse-id/asm-flat-ab.json",
    ]);
    assert_eq!(code, 1);
    for term in ["SG005", "feature-a", "util-a", "util-b"] {
        assert!(out.contains(term), "{out}");
    }
}

#[test]
fn review_is_nonblocking() {
    let (code, out, _) = call(&[
        "verify",
        "inputs/fanout/a.cdx.json",
        "inputs/fanout/b.cdx.json",
        "out/fanout/ev-flat-ab.json",
    ]);
    assert_eq!(code, 0);
    assert!(out.starts_with("Review"));
    assert_eq!(out.matches("SG008").count(), 2);
}

#[test]
fn reports_invalid_invocations() {
    assert_eq!(call(&["--help"]).0, 0);
    assert_eq!(call(&[]).0, 2);
    let (code, _, error) = call(&["verify", "no-file.json", "b", "m"]);
    assert_eq!(code, 2);
    assert!(error.contains("no-file.json"));
}

#[test]
fn inspection_reports_local_occurrences_and_provenance() {
    let (code, out, _) = call(&["inspect", "inputs/reuse-id/a.cdx.json", "--json"]);
    assert_eq!(code, 0);
    let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(parsed["nodes"][2]["pointer"], "/components/1");
    assert_eq!(parsed["dependencies"][0]["depends_on"][0]["id"], "dep");
    assert_eq!(parsed["reference_findings"], serde_json::json!([]));
}
#[test]
fn inspection_identifies_ambiguous_references() {
    let (code, out, _) = call(&["inspect", "out/reuse-id/cdx-flat-ab.json", "--json"]);
    assert_eq!(code, 1);
    let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(parsed["reference_findings"][0]["code"], "SG001");
    let issue = &parsed["reference_findings"][0];
    assert_eq!(issue["id"], "dep");
    assert_eq!(issue["paths"].as_array().unwrap().len(), 2);
    assert_eq!(
        call(&["inspect", "inputs/reuse-id/a.cdx.json", "--bad"]).0,
        2
    );
}

#[test]
fn ambiguous_build_example_is_reviewable() {
    let (code, out, _) = call(&[
        "verify",
        "../../examples/phase03/a.json",
        "../../examples/phase03/b.json",
        "../../examples/phase03/merged.json",
    ]);
    assert_eq!(code, 0);
    assert!(out.starts_with("Review | 1 finding"));
    assert!(out.contains("SG007"));
    assert!(out.contains("/components/0, /components/1"));
    assert!(out.contains("Edge comparison withheld"));
}

fn phase04(flags: &[&str]) -> (i32, String, String) {
    let mut args = vec![
        "verify",
        "../../examples/phase04/a.json",
        "../../examples/phase04/b.json",
        "../../examples/phase04/merged.json",
    ];
    args.extend_from_slice(flags);
    call(&args)
}

#[test]
fn verification_json_is_stable_and_includes_witnesses() {
    let (exit, raw, err) = phase04(&["--json"]);
    assert_eq!(exit, 0);
    assert!(err.is_empty());
    assert_eq!(raw, phase04(&["--json"]).1);
    let r: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(r["report_version"], 5);
    assert_eq!(r["coverage"]["status"], "complete");
    assert_eq!(r["coverage"]["percent"], 100.0);
    assert_eq!(r["documents"]["source_b"], "../../examples/phase04/b.json");
    assert_eq!(r["verdict"], "Review");
    assert_eq!(r["exit_code"], 0);
    assert_eq!(r["findings"][0]["module"], "source_b");
    assert_eq!(r["findings"][0]["after"][1]["from"]["bom_ref"], "tx-2");
    assert_eq!(
        r["findings"][1]["before"][1]["to"]["reference"],
        "/dependencies/1/dependsOn/0"
    );
    assert_eq!(r["relationships"].as_array().unwrap().len(), 3);
}

#[test]
fn strict_changes_exit_policy_and_retains_the_research_verdict() {
    let (exit, raw, _) = phase04(&["--strict", "--json"]);
    let r: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(exit, 1);
    assert_eq!(r["strict"], true);
    assert_eq!(r["exit_code"], 1);
    assert_eq!(r["verdict"], "Review");
    assert_eq!(phase04(&["--json", "--strict"]).1, raw);
    assert_eq!(
        call(&[
            "verify",
            "inputs/reuse-id/a.cdx.json",
            "inputs/reuse-id/b.cdx.json",
            "out/reuse-id/cdx-hier-ab.json",
            "--strict"
        ])
        .0,
        0
    );
}

#[test]
fn json_inconsistency_and_invalid_options_are_distinct() {
    let (exit, raw, _) = call(&[
        "verify",
        "inputs/reuse-id/a.cdx.json",
        "inputs/reuse-id/b.cdx.json",
        "out/reuse-id/asm-flat-ab.json",
        "--json",
    ]);
    let r: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(exit, 1);
    assert_eq!(r["findings"][0]["confidence"], "inferred");
    assert_eq!(r["findings"][0]["details"]["actual"]["name"], "util-b");
    assert_eq!(r["findings"][0]["before"][0]["document"], "source_a");
    for flags in [
        vec!["--json", "--json"],
        vec!["--strict", "--strict"],
        vec!["--unknown"],
    ] {
        let (exit, stdout, stderr) = phase04(&flags);
        assert_eq!(exit, 2);
        assert!(stdout.is_empty() && stderr.contains("Usage"));
    }
}

#[test]
fn terminal_identifies_two_transport_occurrences_and_locations() {
    let (exit, raw, _) = phase04(&[]);
    assert_eq!(exit, 0);
    for needle in [
        "SG008",
        "SG009",
        "transport (tx-2)",
        "transport (tx)",
        "/dependencies/3/dependsOn/0",
        "3 preserved",
    ] {
        assert!(raw.contains(needle), "{raw}");
    }
}

#[test]
fn offline_html_has_paths_and_respects_policy() {
    let (exit, page, err) = phase04(&["--html", "--strict"]);
    assert_eq!(exit, 1);
    assert!(err.is_empty());
    for needle in [
        "<!doctype html>",
        "SG008",
        "SG009",
        "Strict policy",
        "/dependencies/3/dependsOn/0",
        "tx-2",
        "</html>",
    ] {
        assert!(page.contains(needle), "{needle}");
    }
    assert_eq!(phase04(&["--html", "--json"]).0, 2);
    assert_eq!(phase04(&["--json", "--html"]).0, 2);
}

#[test]
fn version_matches_cargo_manifest() {
    for arg in ["--version", "-V"] {
        let (code, out, _) = call(&[arg]);
        assert_eq!(code, 0);
        assert_eq!(out.trim(), concat!("sbomguard ", env!("CARGO_PKG_VERSION")));
    }
}

#[test]
fn partial_reports_expose_the_same_coverage_and_skipped_references() {
    for flag in ["--json", "--html", "--strict"] {
        let (exit, report, err) = call(&[
            "verify",
            "../../examples/phase06/a.json",
            "../../examples/phase06/b.json",
            "../../examples/phase06/merged.json",
            flag,
        ]);
        assert!(err.is_empty());
        assert_eq!(exit, 1);
        if flag == "--json" {
            let v: serde_json::Value = serde_json::from_str(&report).unwrap();
            assert_eq!(v["coverage"]["status"], "partial");
            assert_eq!(v["coverage"]["checked"], 6);
            assert_eq!(v["skipped_links"][1]["to"]["id"], "runtime-a");
            assert_eq!(v["edges_checked"], false);
        } else {
            for expected in [
                "6 of 8",
                "75.00%",
                "SG005",
                "SG007",
                "/dependencies/0/dependsOn/1",
            ] {
                assert!(report.contains(expected), "{expected}");
            }
        }
    }
}

#[test]
fn explicit_mapping_is_visible_and_must_be_a_valid_array() {
    let p = "../../examples/phase07/";
    let files = ["a", "b", "merged", "mapping"].map(|n| format!("{p}{n}.json"));
    let run = |h: &str| {
        call(&[
            "verify",
            &files[0],
            &files[1],
            &files[2],
            "--mapping",
            h,
            "--json",
        ])
    };
    let (code, out, err) = run(&files[3]);
    assert_eq!(code, 1, "{err}");
    assert!(out.contains("supplied") && out.contains("contextual"));
    assert_eq!(run(&files[0]).0, 2);
}

#[test]
fn provisional_paths_are_review_only_and_include_both_sources() {
    let files = ["a", "b", "merged"].map(|n| format!("../../examples/phase10/{n}.json"));
    let run = |flag: &str| call(&["verify", &files[0], &files[1], &files[2], flag]);
    let (exit, out, _) = run("--json");
    assert_eq!(exit, 0);
    let doc: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(doc["report_version"], 5);
    assert_eq!(doc["verdict"], "Review");
    let gains: Vec<_> = doc["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["code"] == "SG008")
        .collect();
    assert_eq!(gains.len(), 2);
    assert!(
        gains
            .iter()
            .all(|f| f["other_source_path"].as_array().unwrap().len() == 2)
    );
    let (_, html, _) = run("--html");
    assert!(html.contains("Other source") && html.contains("Versioned PURLs"));
    assert_eq!(run("--strict").0, 1);
}
