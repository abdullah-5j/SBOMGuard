//! Standalone report. All inventory values are inserted as escaped text nodes.
use super::{describe, role_name};
use sbomguard_core::{
    Finding, Reconciliation,
    report::{Diagnostic, Link, Location, Relation},
};
use std::fmt::{self, Display, Write};

struct Text<'a>(&'a str);
impl Display for Text<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for ch in self.0.chars() {
            match ch {
                '<' => f.write_str("&lt;")?,
                '>' => f.write_str("&gt;")?,
                '&' => f.write_str("&amp;")?,
                '"' => f.write_str("&quot;")?,
                '\'' => f.write_str("&#39;")?,
                c => f.write_char(c)?,
            }
        }
        Ok(())
    }
}

fn location(out: &mut String, n: &Location) {
    write!(
        out,
        "<div class=location><b>{}</b> <code>{}</code><span>{}</span> <code>{}</code></div>",
        role_name(n.document),
        Text(&n.pointer),
        Text(&n.package.to_string()),
        Text(n.bom_ref.as_deref().unwrap_or("No ID"))
    )
    .unwrap();
}

fn evidence(out: &mut String, links: &[Link]) {
    for hop in links {
        let relation = match hop.relation {
            Relation::DependsOn => "dependsOn",
            Relation::Provides => "provides",
        };
        write!(
            out,
            "<div class=proof><strong>{} · {relation}</strong><div>",
            role_name(hop.document)
        )
        .unwrap();
        for e in [&hop.from, &hop.to] {
            write!(out,"<div><b>{}</b> <code>{}</code> &nbsp;·&nbsp; definition <code>{}</code> &nbsp;·&nbsp; reference <code>{}</code></div>",
                Text(&e.name),Text(&e.bom_ref),Text(&e.definition),Text(&e.reference)).unwrap();
        }
        out.push_str("</div></div>");
    }
}

fn route(out: &mut String, label: &str, links: &[Link], path: bool) {
    for (i, hop) in links.iter().enumerate() {
        if i == 0 || !path {
            write!(
                out,
                "<div class=route><small>{label} · {}</small><span>{}<code>{}</code></span>",
                role_name(hop.document),
                Text(&hop.from.name),
                Text(&hop.from.bom_ref)
            )
            .unwrap();
        }
        let arrow = if hop.relation == Relation::Provides {
            "provides →"
        } else {
            "→"
        };
        write!(
            out,
            "<i>{arrow}</i><span>{}<code>{}</code></span>",
            Text(&hop.to.name),
            Text(&hop.to.bom_ref)
        )
        .unwrap();
        if !path || i + 1 == links.len() {
            out.push_str("</div>");
        }
    }
}

fn diagnostic(out: &mut String, d: &Diagnostic, r: &Reconciliation) {
    let title = match &d.finding {
        Finding::NewReach { root, to } => format!("{} gained a path to {}", root.name, to.name),
        Finding::LostReach { root, to } => format!("{} lost a path to {}", root.name, to.name),
        Finding::Redirected {
            from,
            expected,
            actual,
        } => format!(
            "{} switched from {} to {}",
            from.name, expected.name, actual.name
        ),
        _ => describe(&d.finding),
    };
    write!(out,"<article class={}><small>{} &nbsp; / &nbsp; {} &nbsp; / &nbsp; {:?}</small><h3>{}</h3><p>{}</p>",d.level,d.code,d.level,d.confidence,Text(&title),Text(d.reason)).unwrap();
    route(out, "Other source · same PURL", &d.other_source_path, true);
    route(out, "Before", &d.before, d.module.is_some());
    route(out, "After", &d.after, d.module.is_some());
    if let Some(index) = d.mapping {
        let m = &r.mappings[index];
        for n in m.sources.iter().chain(&m.candidates) {
            location(out, n);
        }
    }
    if !d.before.is_empty() || !d.after.is_empty() {
        out.push_str("<details><summary>Inspect definitions and references</summary>");
        write!(out, "<p>{}</p>", Text(&describe(&d.finding))).unwrap();
        evidence(out, &d.other_source_path);
        evidence(out, &d.before);
        evidence(out, &d.after);
        out.push_str("</details>");
    }
    out.push_str("</article>");
}

pub(super) fn render(
    r: &Reconciliation,
    paths: [&str; 3],
    decision: &sbomguard_core::Decision,
) -> String {
    let mut out = String::from(include_str!("report-head.html"));
    use sbomguard_core::Policy;
    let code = decision.exit_code;
    let policy = match decision.policy {
        Policy::Strict => "Strict",
        Policy::Default => "Default",
        Policy::StrictGraph => "Strict graph",
        Policy::StrictAssembly => "Strict assembly",
    };
    write!(out,"<header><small>SBOMGuard &nbsp; / &nbsp; CycloneDX 1.6</small><h1>Merge verification</h1><div class=stats><strong class={:?}>{:?}</strong><span>{} findings</span><span>{} package keys</span><span>{policy} policy · Exit {code}</span></div></header>",
        r.verdict,r.verdict,r.findings.len(),r.mappings.len()).unwrap();
    if matches!(
        decision.policy,
        Policy::StrictGraph | Policy::StrictAssembly
    ) {
        write!(out, "<p>{}</p>", Text(decision.reason)).unwrap();
    }
    out.push_str("<section class=files>");
    for (role, path) in ["Source A", "Source B", "Merged"].into_iter().zip(paths) {
        write!(out, "<div><b>{role}</b><code>{}</code></div>", Text(path)).unwrap();
    }
    write!(
        out,
        "</section><h2>Graph coverage</h2><section><b>{}</b>",
        r.coverage
    )
    .unwrap();
    for (label, n) in [
        ("Sources", &r.coverage.sources),
        ("Merged", &r.coverage.merged),
    ] {
        write!(
            out,
            "<div class=module><span>{label}</span><span>{} checked · {} skipped</span></div>",
            n.checked, n.skipped
        )
        .unwrap();
    }
    if !r.skipped_links.is_empty() {
        out.push_str("<details><summary>Inspect skipped links</summary>");
        for s in &r.skipped_links {
            write!(out,"<div class=proof><strong>{} · {:?}</strong><div><code>{} → {}</code><p>{}</p><code>{} → {}</code></div></div>",
                role_name(s.document),s.relation,Text(&s.from.id),Text(&s.to.id),Text(s.reason),Text(&s.from.pointer),Text(&s.to.pointer)).unwrap();
        }
        out.push_str("</details>");
    }
    for m in r.mappings.iter().filter(|m| !m.evidence.is_empty()) {
        write!(
            out,
            "<details><summary>{:?} · {}</summary><p>{}</p>",
            m.status,
            Text(&m.sources[0].package.name),
            Text(m.reason)
        )
        .unwrap();
        for e in &m.evidence {
            let label = if m.selected.as_ref() == Some(&e.pointer) {
                "Selected"
            } else {
                "Candidate"
            };
            write!(
                out,
                "<b>{label}</b> <code>{}</code><p>{}</p>",
                Text(&e.pointer),
                Text(&e.to_string())
            )
            .unwrap();
        }
        out.push_str("</details>");
    }
    out.push_str("</section><h2>Findings</h2>");
    if r.findings.is_empty() {
        out.push_str("<p>No discrepancies in the checks performed. See module coverage below.</p>");
    }
    for d in &r.findings {
        diagnostic(&mut out, d, r);
    }
    if !r.coordinate_changes.is_empty() {
        out.push_str("<h2>Versioned PURL links</h2><section><p>These changes concern declared package URLs. Build identities remain unresolved.</p>");
        for change in &r.coordinate_changes {
            write!(
                out,
                "<b>{:?}</b> <code>{} → {}</code>",
                change.change,
                Text(&change.from_purl),
                Text(&change.to_purl)
            )
            .unwrap();
            evidence(&mut out, std::slice::from_ref(&change.witness));
        }
        out.push_str("</section>");
    }
    out.push_str("<h2>Module reachability</h2><section>");
    for m in &r.modules {
        write!(
            out,
            "<div class=module><b>{} · {}</b>",
            role_name(m.document),
            Text(
                m.source_root
                    .as_ref()
                    .map_or("No root", |n| n.package.name.as_str())
            )
        )
        .unwrap();
        if let (Some(before), Some(after)) = (m.reachable_before, m.reachable_after) {
            write!(out, "<span>{before} before → {after} after</span>").unwrap();
        } else if let Some(reason) = m.skipped_reason {
            write!(
                out,
                "<span>Build comparison skipped. {}</span>",
                Text(reason)
            )
            .unwrap();
        }
        if let Some(p) = &m.provenance {
            write!(out,"<span>Versioned PURLs · {} before → {} after · anchor <code>{}</code> · boundary <code>{}</code></span>",p.versioned_before,p.versioned_after,Text(&p.merged_anchor.pointer),Text(&p.boundary)).unwrap();
            if let Some(n) = p.isolated_inventory {
                write!(out,"<span>Isolated file root gained a version. {n} exclusive package declarations and original links retained. Build identity unresolved.</span>").unwrap();
            }
            if let Some(url) = &p.version_support {
                write!(out, "<span>Root version added in output. Retained descendant <code>{}</code></span>", Text(url)).unwrap();
            }
        }
        out.push_str("</div>");
    }
    out.push_str(
        "</section><h2>Reconciliation</h2><section><details><summary>Component mappings</summary>",
    );
    for m in &r.mappings {
        write!(
            out,
            "<h4>{:?} · {}</h4><p>{}</p>",
            m.status,
            Text(&m.sources[0].package.name),
            Text(m.reason)
        )
        .unwrap();
        for n in m.sources.iter().chain(&m.candidates) {
            location(&mut out, n);
        }
    }
    out.push_str("</details>");
    if let Some(rows) = &r.relationships {
        write!(
            out,
            "<details><summary>Declared relationships ({})</summary>",
            rows.len()
        )
        .unwrap();
        for row in rows {
            write!(out, "<h4>{:?}</h4>", row.change).unwrap();
            evidence(&mut out, &row.before);
            evidence(&mut out, &row.after);
        }
        out.push_str("</details>");
    } else {
        out.push_str(
            "<p>Relationship comparison withheld due to unresolved references or identities.</p>",
        );
    }
    out.push_str("</section><footer>SBOMGuard · Report v3 · Declared relationships only. Reachability stops at other module roots.</footer></main></body></html>");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn report_escapes_inventory_text_and_file_names() {
        let a = include_str!("../../../examples/phase04/a.json").replace("checkout", "<checkout&>");
        let m = include_str!("../../../examples/phase04/merged.json")
            .replace("checkout", "<checkout&>");
        let r = sbomguard_core::reconcile(&a, include_str!("../../../examples/phase04/b.json"), &m)
            .unwrap();
        let page = render(
            &r,
            ["<file>", "B", "merged"],
            &sbomguard_core::Decision {
                policy: sbomguard_core::Policy::Default,
                exit_code: 0,
                reason: "",
            },
        );
        assert!(!page.contains("<file>") && !page.contains("<checkout&>"));
        assert!(page.contains("&lt;file&gt;") && page.contains("&lt;checkout&amp;&gt;"));
    }
}
