//! Independent expectations from the December merger study.
//! No Python, merger binaries, or generated findings are read by these tests.
use sbomguard_core::{Finding, Report, Verdict, verify};
use std::{fs, path::Path};

fn fixture(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(name);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn observe(case: &str, mode: &str, order: &str) -> Report {
    let (a, b, candidate) = if case == "control" {
        (
            fixture("control/a.json"),
            fixture("control/b.json"),
            fixture(&format!("control/{mode}-{order}.json")),
        )
    } else {
        (
            fixture(&format!("inputs/{case}/a.cdx.json")),
            fixture(&format!("inputs/{case}/b.cdx.json")),
            fixture(&format!("out/{case}/{mode}-{order}.json")),
        )
    };
    let r = verify(&a, &b, &candidate).expect("valid study input");
    // Swapping the baseline arguments must never affect a fixed output.
    assert_eq!(r, verify(&b, &a, &candidate).unwrap());
    r
}

fn check(case: &str, mode: &str, order: &str) {
    let report = observe(case, mode, order);
    let issues = report.findings.as_slice();
    let (first, last) = if order == "ab" {
        ("a", "b")
    } else {
        ("b", "a")
    };
    let duplicate = |finding: &Finding, expected: &str| {
        let Finding::Duplicate { id, paths } = finding else {
            panic!("expected repeated ID, got {finding:?}")
        };
        assert_eq!(id, expected);
        assert_eq!(paths.len(), 2);
        assert_ne!(paths[0], paths[1]);
        assert!(paths.iter().all(|p| p.ends_with("/bom-ref")));
        assert!(!report.edges_checked);
    };
    // Each arm specifies the observed effect, not just the final verdict.
    let expected = match (case, mode) {
        ("reuse-id", "cdx-flat") => {
            assert_eq!(issues.len(), 1);
            duplicate(&issues[0], "dep");
            Verdict::Inconsistent
        }
        ("reuse-id", "asm-hier") => {
            let [dupe, Finding::Missing(p)] = issues else {
                panic!("{report:?}")
            };
            duplicate(dupe, &format!("pkg:maven/com.example/util-{last}@1.0.0"));
            assert_eq!(p.name, format!("util-{first}"));
            Verdict::Inconsistent
        }
        ("reuse-id", "asm-flat" | "asm-assembly") => {
            let [
                Finding::Redirected {
                    from,
                    expected,
                    actual,
                },
                Finding::NewReach { root, to: gained },
                Finding::LostReach {
                    root: old_root,
                    to: lost,
                },
            ] = issues
            else {
                panic!("{report:?}")
            };
            assert_eq!(from.name, format!("feature-{first}"));
            assert_eq!(expected.name, format!("util-{first}"));
            assert_eq!(actual.name, format!("util-{last}"));
            assert_eq!(root.name, format!("module-{first}"));
            assert_eq!(root, old_root);
            assert_eq!(gained, actual);
            assert_eq!(lost, expected);
            Verdict::Inconsistent
        }
        ("nested", "asm-flat" | "asm-assembly" | "asm-hier") => {
            assert_eq!(issues.len(), 4);
            for ((f, path), suffix) in issues.iter().zip(&issues[2..]).zip(["a", "b"]) {
                let Finding::LostReach { root, to: lost } = path else {
                    panic!("{report:?}")
                };
                assert_eq!(root.name, format!("module-{suffix}"));
                assert_eq!(lost.name, format!("util-{suffix}"));
                let Finding::Lost { from, to } = f else {
                    panic!("{report:?}")
                };
                assert_eq!(from.name, format!("feature-{suffix}"));
                assert_eq!(to.name, format!("util-{suffix}"));
            }
            Verdict::Inconsistent
        }
        ("fanout" | "shared-root" | "shared-child" | "same-ref", "asm-hier") => {
            let lib = match case {
                "fanout" => "bridge",
                "shared-root" => "shared-lib",
                _ => "common",
            };
            assert_eq!(issues.len(), 1);
            duplicate(&issues[0], &format!("pkg:maven/com.example/{lib}@1.0.0"));
            Verdict::Inconsistent
        }
        ("fanout", "ev-flat" | "ev-hier" | "asm-flat" | "asm-assembly") => {
            assert_eq!(issues.len(), 2);
            for (f, (module, utility)) in issues
                .iter()
                .zip([("module-a", "util-b"), ("module-b", "util-a")])
            {
                let Finding::NewReach { root, to } = f else {
                    panic!("{report:?}")
                };
                assert_eq!(root.name, module);
                assert_eq!(to.name, utility);
            }
            Verdict::Review
        }
        _ => {
            assert!(issues.is_empty(), "unexpected finding: {report:?}");
            Verdict::Pass
        }
    };
    assert_eq!(report.verdict(), expected);
    assert_eq!(
        report.edges_checked,
        !issues
            .iter()
            .any(|f| matches!(f, Finding::Duplicate { .. }))
    );
}

// Two ordinary, independently filterable Rust tests per mode.
macro_rules! orders {
    ($module:ident,$case:literal,$mode:literal) => {
        mod $module {
            #[test]
            fn ab() {
                crate::check($case, $mode, "ab")
            }
            #[test]
            fn ba() {
                crate::check($case, $mode, "ba")
            }
        }
    };
}
macro_rules! scenario {
    ($module:ident,$case:literal) => {
        mod $module {
            orders!(cdx_flat, $case, "cdx-flat");
            orders!(cdx_hier, $case, "cdx-hier");
            orders!(asm_flat, $case, "asm-flat");
            orders!(asm_hier, $case, "asm-hier");
            orders!(asm_assembly, $case, "asm-assembly");
            orders!(ev_flat, $case, "ev-flat");
            orders!(ev_hier, $case, "ev-hier");
        }
    };
}

scenario!(reuse_id, "reuse-id");
scenario!(shared_root, "shared-root");
scenario!(shared_child, "shared-child");
scenario!(same_ref, "same-ref");
scenario!(versions, "versions");
scenario!(separate, "separate");
scenario!(fanout, "fanout");
scenario!(nested, "nested");

mod control {
    orders!(flat, "control", "flat");
    orders!(hier, "control", "hier");
    orders!(assembly, "control", "assembly");
}
