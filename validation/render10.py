"""Render the frozen Phase 10 comparison. No network or executable is needed."""
from pathlib import Path
from html import escape as esc
import json
import sys
import hashlib

here = Path(__file__).resolve().parent
load = lambda name: json.loads((here / name).read_bytes())
study = load("phase10-mergers.json")
controls = load("phase10-controls.json")
audit = load("phase10-audit.json")
if (study["candidate"] != controls["executables"]["candidate"] or
        study["phase09_sha256"] != hashlib.sha256((here / "phase09-results.json").read_bytes()).hexdigest() or
        audit["checked_ledger"] != hashlib.sha256((here / "phase10-controls.json").read_bytes()).hexdigest()):
    raise ValueError("Mismatched results")
t = study["totals"]
s = controls["summary"]["candidate"]
rows = study["results"]
modes = {"cdx-flat": "CycloneDX CLI · flat", "cdx-hier": "CycloneDX CLI · hierarchical",
         "asm-flat": "sbomasm · flat", "asm-hier": "sbomasm · hierarchical", "asm-assembly": "sbomasm · assembly",
         "ev-flat": "cdx-ev · flat", "ev-hier": "cdx-ev · hierarchical"}


def family(row):
    a, b, _ = row["file"].split("_")
    x, y = a.split("-")[0], b.split("-")[0]
    return x if x == y else "mixed"


out = ["""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>SBOMGuard · Phase 10 | Comparing root reachability</title>
<style>
*{box-sizing:border-box}body{font:16px/1.55 system-ui,sans-serif;color:#142f3c;margin:0;background:#f5f5f0}
main{width:min(1060px,93%);margin:24px auto 75px}header{background:#112f3c;color:white;padding:clamp(20px,4vw,44px);border-radius:18px}
.tag,small{font:600 12px/1.5 Consolas,monospace;text-transform:uppercase;letter-spacing:1.2px}.tag{color:#84f1d6}
h1{font-size:clamp(30px,4.2vw,49px);line-height:1.1;letter-spacing:-.04em;margin:20px 0;max-width:840px}
h2{letter-spacing:-.025em;font-size:25px;margin:30px 0 10px;line-height:1.2}p{margin:7px 0}header p{max-width:810px;color:#d6e5e9}
.bar{display:grid;grid-template-columns:56px 1fr 118px;align-items:center;gap:14px;margin:13px 0;font-size:14px}
.bar div{height:16px;background:#294956;border-radius:4px;overflow:hidden}.bar i{display:block;height:100%;background:#71e3be}
.bar.old i{background:#f4b078}.bar b{text-align:right}
.metrics{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:14px 0}
article,section,details{background:white;border:1px solid #d4dfdb;border-radius:12px}
article,section{padding:18px}article b{display:block;font-size:29px;color:#096456;letter-spacing:-.025em}article p{font-size:14px}
.note{background:#ffefda;border-left:4px solid #cf813b;padding:15px 20px;border-radius:7px}
.wrap{overflow:auto;padding:0}table{width:100%;border-collapse:collapse;text-align:right;white-space:nowrap;font-size:14px}
td,th{padding:10px;border-bottom:1px solid #e2e8e6}th{background:#e7eeeb}td:first-child,th:first-child{text-align:left}
.path{padding:12px 16px;border-left:3px solid #15876f;background:#ebf6f2;margin:12px 0;overflow-wrap:anywhere}
.path b{display:block}.filters{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin:15px 0}
input,select,button{font:inherit;font-size:14px;color:#12323f;padding:9px;border-radius:8px;border:1px solid #b9c9c5;background:white;max-width:100%}
input{min-width:120px;flex:1}button{cursor:pointer}details{margin:6px 0}summary{display:grid;grid-template-columns:2fr 1.35fr 1fr 1fr;gap:8px;cursor:pointer;padding:12px;font-size:14px;align-items:center}
summary b{overflow-wrap:anywhere}summary b:before{content:"+ ";color:#096456}details[open] summary{background:#eaf6f0}
details[open] summary b:before{content:"− "}.inner{padding:14px;overflow-wrap:anywhere;font-size:14px}
code{font-size:13px;overflow-wrap:anywhere}footer{font-size:13px;margin-top:20px}
@media(max-width:700px){.metrics{grid-template-columns:1fr;gap:6px}article{padding:10px 15px}article b{font-size:24px}article p{margin:3px 0}
.bar{grid-template-columns:32px 1fr 95px;font-size:12px;gap:10px}summary{grid-template-columns:1fr 1fr;font-size:13px}
summary b{grid-column:1/-1}.filters input{flex-basis:100%}.filters select{flex:1}}
@media print{details,.filters{display:none}header,header p,.tag{background:white;color:black}}
</style></head><body><main>"""]
out.append(f"""<header><div class=tag>SBOMGuard / Phase 10 / Paired replay</div>
<h1>Tracing dependencies through shared components</h1>
<p>The same 308 merger outputs were checked with RC3 and RC4. The independent audit recorded {t['expected']:,} changes in
which versioned package URLs each source root could reach.</p>""")
for label, key in [("RC3", "before"), ("RC4", "after")]:
    pct = 100*t[key]/t["expected"]
    out.append(f'<div class="bar {"old" if key=="before" else ""}">{label}<div><i style="width:{pct}%"></i></div><b>{t[key]:,} · {pct:.1f}%</b></div>')
out.append(f"""</header><div class=metrics>
<article><small>Changed outputs</small><b>{t['before_any']} → {t['after_any']} of {t['affected']}</b>
<p>Outputs with at least one matching path finding. Duplicate IDs prevented path scoring on {t['withheld']} other outputs.</p></article>
<article><small>Controlled mutations</small><b>{s['exact']:,} / 1,000</b><p>{s['clean']['Pass']} clean controls passed.
The checker left all {s['weak_focus']['ambiguous']} deliberately ambiguous targets unresolved.</p></article>
<article><small>Component assignments</small><b>{s['wrong']} / {sum(s['assignments'].values()):,} wrong</b>
<p>These observations repeat 5,742 known placements. All {t['mappings']:,} mapping records on real outputs were unchanged.</p></article></div>
<div class=note><strong>How far does this go?</strong> The Phase 09 corpus informed the implementation.
The measured agreement covers declared versioned package URLs on these files. A shared URL alone cannot establish an identical build.</div>
<h2>Where the additional evidence came from</h2>
<section class=wrap><table><thead><tr><th>Source group</th><th>Runs</th><th>Scorable</th><th>Changed</th><th>RC3 hits</th><th>RC4 hits</th><th>Audited changes</th></tr></thead><tbody>""")
for k, name in [("npm","npm"),("python","Python"),("go","Go"),("rust","Rust"),("container","Containers"),("mixed","Mixed")]:
    items = [r for r in rows if family(r)==k]
    cells = [len(items),sum(r["scope"]=="both_roots" for r in items),sum(bool(r["expected"]) for r in items)]
    cells.extend(sum(r[x] for r in items) for x in ["before","after","expected"])
    out.append("<tr><td>"+name+"</td>"+"".join(f"<td>{x:,}</td>" for x in cells)+"</tr>")
out.append(f"""</tbody></table></section>
<h2>One example from the npm study</h2><section>
<p>In the flat sbomasm output, checkout and setup-node shared one lockfile entry. RC3 flagged uncertain identity.
RC4 also exposed all 81 changed destinations across both roots.</p>
<div class=path><b>Original route in the other source</b>setup-node → package-lock.json → @actions/cache@4.0.3</div>
<div class=path><b>New route after merging</b>checkout → package-lock.json → @actions/cache@4.0.3</div>
<p>All {t['other_source_paths']:,} gains have supporting routes in the other source. RC4 also reported {t['lost']} lost destinations.
The {t['coordinate_hits']} missing direct PURL links in four schema-invalid outputs are separate from build-level findings.</p></section>
<h2>Inspect the paired outputs</h2><p>Every row shows the number of matched destinations before and after the change.
The verdict remained the same in all 308 runs. Expand a row for path evidence.</p>
<div class=filters><input id=q type=search placeholder="Find a project" aria-label="Search projects">
<select id=mode aria-label="Merger mode"><option value="">All merger modes</option>""")
for key,name in modes.items():
    out.append(f'<option value="{key}">{name}</option>')
out.append("""</select><select id=group aria-label="Audit result"><option value="">All outcomes</option>
<option value=new>Improved</option><option value=changed>All changed graphs</option>
<option value=clean>No change in reachability</option><option value=broken>Withheld</option></select>
<output id=count>308 outputs</output></div>""")
for r in sorted(rows, key=lambda x:(x["before"]-x["after"],x["file"])):
    a,b,mode = r["file"][:-5].split("_")
    category = ("broken" if r["scope"]!="both_roots" else "changed" if r["expected"] else "clean")
    if r["after"] > r["before"]:
        category += " new"
    delta = "Withheld" if category=="broken" else f"{r['before']} → {r['after']} of {r['expected']}" if r["expected"] else "No change"
    out.append(f"""<details data-mode="{mode}" data-kind="{category}" data-file="{esc(r['file'])}">
<summary><b>{esc(a)} + {esc(b)}</b><span>{modes[mode]}</span><span>{r['verdict']}</span><span>{delta}</span></summary>
<div class=inner><p>Additional root checks {len(r['fallback_roles'])} · Other-source paths {r['other_source_paths']} · Direct PURL observations {r['coordinate_hits']}</p>""")
    for e in r["path_examples"]:
        path = e["path"]
        chain = " → ".join([path[0]["from"]]+[x["to"] for x in path])
        out.append(f'<div class=path><b>{e["code"]} · {e["role"]} · {esc(e["purl"])}</b>{esc(chain)}<br><code>'+
                   esc(" · ".join(x["slot"] for x in path))+'</code></div>')
    out.append(f'<code>{esc(r["file"])}<br>SHA-256 {r["sha256"]}</code></div></details>')
out.append("""<footer>Frozen Phase 09 outputs · 23 inventories · 22 pairs · 7 modes · both input orders</footer>
<script>
const mode=document.querySelector('#mode'),group=document.querySelector('#group'),q=document.querySelector('#q');
function refresh(){let n=0;for(const el of document.querySelectorAll('details')){
 el.hidden=!((!mode.value||el.dataset.mode===mode.value)&&(!group.value||el.dataset.kind.split(' ').includes(group.value))&&el.dataset.file.includes(q.value.trim().toLowerCase()));
 if(!el.hidden)n++;
}document.querySelector('#count').textContent=n+' outputs'}
group.onchange=mode.onchange=q.oninput=refresh;
</script></main></body></html>""")
Path(sys.argv[1]).write_bytes("".join(out).encode())
