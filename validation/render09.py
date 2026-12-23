"""Offline explorer of the recorded Phase 09 ledger."""
from html import escape as esc
import json
from pathlib import Path
import sys
from collections import Counter

base = Path(__file__).resolve().parent
data = json.loads((base / "phase09-results.json").read_bytes())
rows = data["results"]
modes = {"cdx-flat":"CycloneDX CLI · flat", "cdx-hier":"CycloneDX CLI · hierarchical",
         "asm-flat":"sbomasm · flat", "asm-hier":"sbomasm · hierarchical",
         "asm-assembly":"sbomasm · assembly", "ev-flat":"cdx-ev · flat", "ev-hier":"cdx-ev · hierarchical"}


def delta(a):
    return a.get("new_paths", 0) + a.get("lost_paths", 0)


def bucket(r):
    a = r["audit"]
    if a["duplicate_ids"]:
        return "collision"
    if delta(a):
        return "detected" if a["exact_paths"] else "miss"
    return "stable"


def family(r):
    l, h = (r[k].split("-")[0] for k in ("left", "right"))
    return l if l == h else "cross"


doc = ["""<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SBOMGuard · Phase 09 | Real merger study</title>
<style>
*{box-sizing:border-box}body{font:16px/1.52 system-ui,sans-serif;color:#153344;background:#f5f5f0;margin:0}
main{width:min(1080px,94%);margin:22px auto 80px}
header{border-radius:18px;background:#102d3c;color:#fafbf8;padding:clamp(20px,4vw,46px)}
h1{font-size:clamp(31px,4.8vw,54px);line-height:1.08;letter-spacing:-.04em;margin:22px 0 16px;max-width:845px}
h2{font-size:25px;line-height:1.2;letter-spacing:-.02em;margin:34px 0 13px}h3{font-size:17px;margin:0 0 8px}
header p{color:#d6e3e9;max-width:755px}p{margin:8px 0}small,.tag{font:bold 12px/1.5 Consolas,monospace;letter-spacing:1px;text-transform:uppercase}
.tag{color:#8fefd7}.track{display:flex;overflow:hidden;border-radius:8px;height:16px;background:#f6b98c;margin-top:22px}
.track i{background:#50d7b2;width:8.127%}.legend{display:flex;justify-content:space-between;gap:18px;font-weight:600;font-size:14px;margin-top:7px}
.legend span:first-child{color:#8fefd7}.legend span:last-child{color:#ffc9a5;text-align:right}
.metrics,.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:14px 0}.grid{grid-template-columns:1fr 1fr}
article,section,details{border:1px solid #dae0dd;background:white;border-radius:11px}article,section{padding:19px}
article b{display:block;font-size:30px;letter-spacing:-.04em;color:#126452}article p,section p{font-size:14px}
.note{background:#fff1df;padding:16px 20px;border-left:4px solid #df9057;border-radius:6px}
table{width:100%;border-collapse:collapse;text-align:right;white-space:nowrap;font-size:14px}td,th{padding:10px;border-bottom:1px solid #e3e9e8}
td:first-child,th:first-child{text-align:left}th{background:#e9efeb}section.table{padding:0;overflow:auto}
.path{border-left:3px solid #1d8676;background:#edf6f2;border-radius:4px;padding:11px;overflow-wrap:anywhere;margin:8px 0}
.miss{background:#fff2e4;border-color:#ca722b}.path span{display:block;font-size:13px}
.filters{display:flex;gap:8px;flex-wrap:wrap;margin:15px 0;align-items:center}
input,select{font:inherit;font-size:14px;background:white;color:#153344;border:1px solid #bacbc8;border-radius:7px;padding:10px;max-width:100%}
input{flex:1;min-width:170px}output{font-size:14px}summary{cursor:pointer;display:grid;align-items:center;grid-template-columns:2fr 1.3fr .8fr 1fr;gap:10px;
font-size:14px;padding:12px 14px}summary strong{overflow-wrap:anywhere}summary strong:before{content:"+ ";color:#177361}
details[open] summary strong:before{content:"− "}details{margin-top:6px}details[open] summary{background:#e7f5f0}
.inner{padding:14px;overflow-wrap:anywhere;font-size:14px}.inner code{display:block;font-size:12px}footer{margin-top:20px;font-size:14px}
em{color:#a64e10;font-style:normal;font-weight:bold}section small{color:#14725f}
@media(max-width:740px){.metrics,.grid{grid-template-columns:1fr;gap:6px}article{padding:12px 15px}article b{font-size:24px}
article p{margin:2px 0}summary{grid-template-columns:1fr 1fr;padding:10px;font-size:13px}summary strong{grid-column:1/-1}
summary span:last-child{grid-column:1/-1}.filters input{flex-basis:100%}select{flex:1}header{padding:19px}.legend{font-size:12px}}
@media print{.filters,details{display:none}header{background:white;color:black}header p,.tag{color:black}}
</style></head><body><main>
<header><div class=tag>SBOMGuard &nbsp; / &nbsp; Phase 09 &nbsp; / &nbsp; External mergers</div>
<h1>Which dependencies became reachable after merging?</h1>
<p>Three tools produced 308 outputs from 23 real inventories. An independent traversal found 7,678 changes in which
versioned packages a source root could reach. SBOMGuard named 624 of those changes.</p>
<div class=track><i></i></div><div class=legend><span>624 identified · 8.1%</span><span>7,054 without a matching path finding</span></div>
</header>
<div class=metrics><article><small>Changed root graphs</small><b>98 / 274</b><p>34 additional outputs had duplicate IDs and were excluded from path scoring.</p></article>
<article><small>At least one match</small><b>24 / 98</b><p>16 had every change identified, 8 had partial detection and 74 had none identified.</p></article>
<article><small>Duplicate IDs</small><b>376 / 376</b><p>All observed ID collisions were flagged. All 34 affected outputs were Inconsistent.</p></article></div>
<div class=note><strong>How to interpret the numbers</strong> Each change counts one source root and versioned package per output.
Input orders and merger modes repeat the same pairings. Some flat merges intentionally combine dependency lists.
A changed graph shows a difference in the SBOM, without establishing a change in installed software.</div>
<h2>What happened in each merger mode?</h2>
<section class=table><table><thead><tr><th>Mode</th><th>Runs</th><th>Duplicate IDs¹</th><th>Graphs checked</th>
<th>Changed</th><th>Any path hit</th><th>Destinations identified</th></tr></thead><tbody>"""]
for mode, name in modes.items():
    sub = [r["audit"] for r in rows if r["mode"] == mode]
    broken = sum(bool(a["duplicate_ids"]) for a in sub)
    n = sum(map(delta, sub))
    hits = sum(a.get("exact_paths",0) for a in sub)
    rate = f"{hits:,} / {n:,}" if n else "—"
    doc.append(f"""<tr><td>{name}</td><td>{len(sub)}</td><td>{broken}</td><td>{len(sub)-broken}</td>
<td>{sum(bool(delta(a)) for a in sub)}</td><td>{sum(bool(a.get('exact_paths')) for a in sub)}</td><td>{rate}</td></tr>""")
doc.append("""</tbody></table></section><p>¹ Outputs with at least one duplicate identifier. A dash means no changed destinations were available to score.</p>
<h2>Two traces from the original output files</h2><div class=grid>""")
for filename, title in [("container-alpine_container-nginx_ev-flat.json","Container · detected"),
                        ("npm-checkout_npm-setup-node_asm-flat.json","npm · missed")]:
    r = next(x for x in rows if x["file"] == filename)
    e = r["audit"]["path_examples"][0]
    doc.append(f'<section><small>{title}</small><h3>{modes[r["mode"]]}</h3>')
    doc.append('<div class="path '+('' if e['detected'] else 'miss')+'">'+esc(" → ".join(
        [e["path"][0]["from"]] + [x["to"] for x in e["path"]]))+'</div>')
    doc.append("<p>" + ("The Alpine root gained a route through the shared OS entry. All 53 new destinations received SG008."
               if e["detected"] else "Both projects use package-lock.json. They now share one file node. SG007 raised identity uncertainty but named none of the 81 changed destinations across both roots.") + "</p></section>")
doc.append("""</div><h2>Inspect all 308 outputs</h2><p>Open a row for finding counts, coverage, file hash and a sample path where available.
Each pair ran in both directions. The graph column counts identified destinations over all changes.</p>
<div class=filters><input id=q type=search placeholder="Find a project or diagnostic" aria-label="Search outputs">
<select id=eco aria-label="Ecosystem"><option value="">All ecosystems</option>""")
for f in ("npm", "python", "go", "rust", "container", "cross"):
    doc.append(f'<option value="{f}">{f}</option>')
doc.append('</select><select id=mode aria-label="Mode"><option value="">All merger modes</option>')
for k, v in modes.items():
    doc.append(f'<option value="{k}">{v}</option>')
doc.append("""</select><select id=kind aria-label="Outcome"><option value="">All outcomes</option>
<option value=miss>Changed · no path hit</option><option value=detected>Changed · any path hit</option>
<option value=collision>Duplicate IDs</option><option value=stable>No path changes</option></select>
<output id=count aria-live=polite>308 runs</output></div>""")
for r in sorted(rows, key=lambda r: (-delta(r["audit"]), r["file"])):
    a = r["audit"]
    codes = " · ".join(f"{k} × {v}" for k,v in sorted(r["codes"].items())) or "None"
    condition = ("<em>Duplicate IDs</em>" if a["duplicate_ids"] else
                 f"{a['exact_paths']} / {delta(a)} changes" if delta(a) else "No path changes")
    doc.append(f"""<details data-eco="{family(r)}" data-kind="{bucket(r)}" data-mode="{r['mode']}"
data-term="{esc((r['file']+' '+codes+' '+r['verdict']).lower())}"><summary>
<strong>{esc(r['left'])} + {esc(r['right'])}</strong><span>{modes[r['mode']]}</span><span>{r['verdict']}</span>
<span>{condition}</span></summary><div class=inner><b>{codes}</b>
<p>Direct coverage {r['checked']:,} / {r['total']:,} · Modules checked {r['modules_checked']} / 2 · Schema {'valid' if r['schema_valid'] else 'invalid'}</p>""")
    if "new_paths" in a:
        doc.append(f"<p>New destinations {a['new_paths']} · Lost destinations {a['lost_paths']} · Lost direct PURL links {a['direct_lost']}</p>")
    for e in a.get("path_examples", []):
        path = e["path"]
        style, title = ("", "Identified") if e["detected"] else ("miss","No matching path finding")
        doc.append(f'<div class="path {style}"><b>{title} · {e["code"]}</b><span>' +
                   esc(" → ".join([path[0]["from"]] + [x["to"] for x in path])) +
                   '</span><code>'+esc(e["purl"])+'</code><code>'+esc(" · ".join(x["slot"] for x in path))+'</code></div>')
    for attr, title in [("duplicate_examples","Duplicate ID"),("missing_examples","Missing package URL")]:
        for item in a[attr]:
            doc.append(f"<code>{title} · {esc(item)}</code>")
    for edge in a.get("direct_examples", []):
        doc.append("<code>Direct change · " + esc(" → ".join(edge)) + "</code>")
    doc.append(f'<p>{esc(r["file"])}</p><code>SHA-256 {r["sha256"]}</code></div></details>')
doc.append("""<footer>SBOMGuard RC3 · CycloneDX CLI 0.33.1 · sbomasm 2.1.3 · cdx-ev 1.2.8</footer></main>
<script>
const filters=['eco','kind','mode'].map(x=>document.getElementById(x)),query=document.getElementById('q');
function refresh(){
let n=0;for(const el of document.querySelectorAll('details')){
el.hidden=!(filters.every(f=>!f.value||el.dataset[f.id]===f.value)&&el.dataset.term.includes(query.value.trim().toLowerCase()));
if(!el.hidden)n++;
}document.getElementById('count').textContent=n+' runs'}
filters.forEach(f=>f.onchange=refresh);query.oninput=refresh;
</script></body></html>""")
Path(sys.argv[1]).write_bytes("".join(doc).encode())
