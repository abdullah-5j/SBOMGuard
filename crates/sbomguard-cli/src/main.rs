mod html;
use sbomguard_core::{
    Document, Finding, MappingHint, Policy, Reconciliation, Verdict,
    reconcile_documents_with_hints,
    report::{Change, Link, Role},
};
use std::{env, fs, path::Path, process::ExitCode};

const USAGE: &str = "Usage: sbomguard --version\n       sbomguard verify <source-a.json> <source-b.json> <merged.json> [--json | --html] [--strict | --strict=graph | --strict=assembly] [--mapping assignments.json]\n       sbomguard inspect <file.json> [--json]\nScope: CycloneDX 1.6 JSON. Read-only. Exit 0 pass/review, 1 inconsistent, 2 input error. --strict also exits 1 for review. --strict=graph allows identity-only review on a proven unchanged declaration graph. --strict=assembly allows verified wrappers and empty leaf omissions. Unreferenced flat assembly metadata requires every source row.";

fn read(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn describe(f: &Finding) -> String {
    match f {
        Finding::DuplicateDeclaration { id, paths } => format!(
            "duplicate dependency row for {id:?} at {}",
            paths.join(", ")
        ),
        Finding::ConflictingDeclaration {
            id,
            relation,
            paths,
        } => format!(
            "different {} lists for {id:?} at {}",
            relation.field(),
            paths.join(", ")
        ),
        Finding::RepeatedTarget {
            id,
            relation,
            target,
            paths,
        } => format!(
            "repeated {} target {target:?} for {id:?} at {}",
            relation.field(),
            paths.join(", ")
        ),
        Finding::Duplicate { id, paths } => format!("repeated ID {id:?} at {}", paths.join(", ")),
        Finding::Dangling { id, path } => format!("unresolved ID {id:?} at {path}"),
        Finding::Missing(p) => format!("missing component {p}"),
        Finding::Lost { from, to } => format!("lost {from} -> {to}"),
        Finding::Redirected {
            from,
            expected,
            actual,
        } => format!("{from} expected {expected}, found {actual}"),
        Finding::Added { from, to } => format!("added {from} -> {to}"),
        Finding::Ambiguous {
            package,
            candidates,
        } => format!(
            "unresolved identity {package} ({}), candidates {}",
            package
                .identity_issue()
                .unwrap_or("incomplete or repeated evidence"),
            candidates.join(", ")
        ),
        Finding::ProvidesChanged { from, to, added } => format!(
            "{} provides link {from} -> {to}",
            if *added { "added" } else { "lost" }
        ),
        Finding::LostReach { root, to } => format!("{root} no longer reaches {to}"),
        Finding::NewReach { root, to } => format!("{root} now reaches {to}"),
    }
}

fn run() -> Result<u8, String> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() == 1 && (args[0] == "--version" || args[0] == "-V") {
        println!("sbomguard {}", env!("CARGO_PKG_VERSION"));
        return Ok(0);
    }
    if args.len() == 1 && (args[0] == "--help" || args[0] == "-h") {
        println!("{USAGE}");
        return Ok(0);
    }
    if let [verb, path, options @ ..] = args.as_slice()
        && verb == "inspect"
    {
        let json = options.len() == 1 && options[0] == "--json";
        if !options.is_empty() && !json {
            return Err(USAGE.into());
        }
        let doc = Document::parse(&read(Path::new(path))?)?;
        let issues = doc.reference_findings();
        if json {
            let mut projection = serde_json::to_value(&doc).map_err(|e| e.to_string())?;
            if let Some(nodes) = projection["nodes"].as_array_mut() {
                for (value, node) in nodes.iter_mut().zip(doc.occurrences()) {
                    value["identity_issue"] = serde_json::json!(node.package.identity_issue());
                }
            }
            projection["specVersion"] = serde_json::json!("1.6");
            projection["report_version"] = serde_json::json!(5);
            projection["reference_findings"] = serde_json::json!(
                issues
                    .iter()
                    .map(|f| {
                        let mut message =
                            serde_json::json!({"code": f.code(), "description": describe(f)});
                        match f {
                            Finding::DuplicateDeclaration { .. }
                            | Finding::ConflictingDeclaration { .. }
                            | Finding::RepeatedTarget { .. } => {
                                let data = serde_json::json!(f);
                                for (key, value) in data["details"].as_object().unwrap() {
                                    message[key] = value.clone();
                                }
                            }
                            Finding::Duplicate { id, paths } => {
                                message["id"] = serde_json::json!(id);
                                message["paths"] = serde_json::json!(paths);
                            }
                            Finding::Dangling { id, path } => {
                                message["id"] = serde_json::json!(id);
                                message["paths"] = serde_json::json!([path]);
                            }
                            _ => {}
                        }
                        message
                    })
                    .collect::<Vec<_>>()
            );
            println!(
                "{}",
                serde_json::to_string_pretty(&projection).map_err(|e| e.to_string())?
            );
        } else {
            println!(
                "CycloneDX 1.6 | {} occurrences | {} dependency declarations",
                doc.occurrences().len(),
                doc.dependencies()
                    .map_or(0, <[sbomguard_core::Declaration]>::len)
            );
            for node in doc.occurrences() {
                println!(
                    "{}  {}  {}  {}",
                    node.pointer,
                    node.bom_ref.as_deref().unwrap_or("(no ref)"),
                    node.package.kind,
                    node.package
                );
                if let Some(reason) = node.package.identity_issue() {
                    println!("  Identity review suggested ({reason})");
                }
            }
            for issue in &issues {
                println!("{}  {}", issue.code(), describe(issue));
            }
        }
        return Ok(u8::from(!issues.is_empty()));
    }
    let [verb, a, b, m, options @ ..] = args.as_slice() else {
        return Err(USAGE.into());
    };
    if verb != "verify" {
        return Err(USAGE.into());
    }
    let (mut json, mut html) = (false, false);
    let mut policy = Policy::Default;
    let mut supplied: Option<Vec<MappingHint>> = None;
    let mut flags = options.iter();
    while let Some(option) = flags.next() {
        match option.to_str() {
            Some("--json") if !json && !html => json = true,
            Some("--html") if !html && !json => html = true,
            Some("--strict") if policy == Policy::Default => policy = Policy::Strict,
            Some("--strict=assembly") if policy == Policy::Default => {
                policy = Policy::StrictAssembly
            }
            Some("--strict=graph") if policy == Policy::Default => policy = Policy::StrictGraph,
            Some("--mapping") if supplied.is_none() => {
                let file = flags.next().ok_or(USAGE)?;
                let content = read(Path::new(file))?;
                let hints: Vec<MappingHint> =
                    serde_json::from_str(content.trim_start_matches('\u{feff}'))
                        .map_err(|e| format!("mapping: {e}"))?;
                if hints.is_empty() {
                    return Err("mapping: expected at least one assignment".into());
                }
                supplied = Some(hints);
            }
            _ => return Err(USAGE.into()),
        }
    }
    let parse = |path: &std::ffi::OsStr, label: &str| {
        Document::parse(&read(Path::new(path))?).map_err(|e| format!("{label}: {e}"))
    };
    let docs = [
        parse(a, "source A")?,
        parse(b, "source B")?,
        parse(m, "merged")?,
    ];
    let report = reconcile_documents_with_hints(
        &docs[0],
        &docs[1],
        &docs[2],
        supplied.as_deref().unwrap_or_default(),
    )?;
    let decision = policy.decide(&report, docs.each_ref());
    let code = decision.exit_code;
    let strict = policy != Policy::Default;
    let paths = [a, b, m].map(|p| Path::new(p).to_string_lossy());
    if json {
        use std::io::{self, Write};
        #[derive(serde::Serialize)]
        struct Output<'a> {
            #[serde(flatten)]
            report: &'a Reconciliation,
            documents: serde_json::Value,
            strict: bool,
            #[serde(skip_serializing_if = "Option::is_none")]
            decision: Option<&'a sbomguard_core::Decision>,
            exit_code: u8,
        }
        let output = Output {
            report: &report,
            documents: serde_json::json!({"source_a":paths[0],"source_b":paths[1],"merged":paths[2]}),
            strict,
            decision: matches!(policy, Policy::StrictGraph | Policy::StrictAssembly)
                .then_some(&decision),
            exit_code: code,
        };
        let mut stdout = io::BufWriter::new(io::stdout().lock());
        serde_json::to_writer_pretty(&mut stdout, &output).map_err(|e| e.to_string())?;
        writeln!(stdout)
            .and_then(|_| stdout.flush())
            .map_err(|e| e.to_string())?;
    } else if html {
        println!(
            "{}",
            html::render(&report, paths.each_ref().map(|p| p.as_ref()), &decision)
        );
    } else {
        print_report(&report, paths.each_ref().map(|p| p.as_ref()));
        if policy == Policy::StrictAssembly {
            println!("Strict assembly policy | Exit {code} | {}", decision.reason);
        } else if policy == Policy::StrictGraph {
            println!("Strict graph policy | Exit {code} | {}", decision.reason);
        } else if strict && report.verdict == Verdict::Review {
            println!("{}", decision.reason);
        }
    }
    Ok(code)
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::SourceA => "A",
        Role::SourceB => "B",
        Role::Merged => "merged",
    }
}

fn print_link(side: &str, link: &Link) {
    let relation = link.relation.field();
    println!(
        "  {side} [{}] {} ({}) {relation} {} ({})  {} -> {}",
        role_name(link.document),
        link.from.name,
        link.from.bom_ref,
        link.to.name,
        link.to.bom_ref,
        link.from.reference,
        link.to.reference
    );
}

fn print_report(report: &Reconciliation, paths: [&str; 3]) {
    println!(
        "{:?} | {} finding(s)",
        report.verdict,
        report.findings.len()
    );
    if !report.findings.is_empty() {
        for (label, path) in ["A", "B", "merged"].into_iter().zip(paths) {
            println!("  [{label}] {path}");
        }
    }
    for m in report.mappings.iter().filter(|m| !m.evidence.is_empty()) {
        let s = &m.sources[0];
        println!(
            "{:?} [{}] {} | {}",
            m.status,
            role_name(s.document),
            s.pointer,
            m.reason
        );
        for e in &m.evidence {
            let action = if m.selected.as_ref() == Some(&e.pointer) {
                "selected"
            } else {
                "candidate"
            };
            println!("  {action} {} | {e}", e.pointer);
        }
    }
    for d in &report.findings {
        println!("{}  {}", d.code, describe(&d.finding));
        println!("  {:?} | {}", d.confidence, d.reason);
        if let Some(i) = d.mapping {
            let mapping = &report.mappings[i];
            for node in mapping.sources.iter().chain(&mapping.candidates) {
                println!(
                    "  [{}] {}  {}",
                    role_name(node.document),
                    node.pointer,
                    node.package
                );
            }
        }
        for link in &d.other_source_path {
            print_link("other source (same PURL)", link);
        }
        for link in &d.before {
            print_link("before", link);
        }
        for link in &d.after {
            print_link("after ", link);
        }
    }
    for change in &report.coordinate_changes {
        println!(
            "Versioned PURL link {:?} | {} -> {} (build unresolved)",
            change.change, change.from_purl, change.to_purl
        );
        print_link("witness", &change.witness);
    }
    println!("Coverage | {}", report.coverage);
    for skipped in report.skipped_links.iter().take(5) {
        println!(
            "  Skipped [{}] {} -> {}  {}",
            role_name(skipped.document),
            skipped.from.pointer,
            skipped.to.pointer,
            skipped.reason
        );
    }
    if report.skipped_links.len() > 5 {
        println!("  See --json or --html for all skipped links.");
    }
    if let Some(rows) = &report.relationships {
        let count = |change| rows.iter().filter(|r| r.change == change).count();
        println!(
            "Declared links | {} preserved, {} lost, {} added, {} exempt",
            count(Change::Preserved),
            count(Change::Lost),
            count(Change::Added),
            count(Change::Exempt)
        );
    } else {
        println!(
            "Edge comparison withheld because references or identities could not be resolved uniquely."
        );
    }
    for m in &report.modules {
        let label = role_name(m.document);
        if let (Some(before), Some(after)) = (m.reachable_before, m.reachable_after) {
            println!("Module [{label}] | {before} reachable before, {after} after");
        } else if let Some(why) = m.skipped_reason {
            println!("Module [{label}] | Build comparison skipped. {why}");
        }
        if let Some(p) = &m.provenance {
            println!(
                "  Versioned PURLs | {} before, {} after | anchor {} | boundary {}",
                p.versioned_before, p.versioned_after, p.merged_anchor.pointer, p.boundary
            );
            if let Some(n) = p.isolated_inventory {
                println!(
                    "  Isolated file root gained a version. {n} exclusive package declarations and original links retained. Build identity unresolved."
                );
            }
            if let Some(url) = &p.version_support {
                println!("  Root version added in output. Retained descendant: {url}");
            }
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::from(2)
        }
    }
}
