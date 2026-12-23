"""Render the frozen findings as a self-contained HTML explorer."""
from html import escape
import json
from pathlib import Path
import sys

from phase08_cases import HERE, MANIFEST, require, sha

source = json.loads(MANIFEST.read_bytes())
ledger = (HERE / "phase08-results.json").read_bytes()
data = json.loads(ledger)
audit = json.loads((HERE / "phase08-audit.json").read_bytes())
require(sha(ledger) == audit["checked_ledger"] and sha(MANIFEST.read_bytes()) == data["manifest_sha256"],
        "Mismatched study files")
old = data["summary"]["baseline"]
new = data["summary"]["candidate"]
pairs = audit["real_pairs"]
html = ["""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SBOMGuard / Phase 08 field study</title>
<style>
*{box-sizing:border-box}body{background:#f5f4ef;color:#112e35;margin:0;font:16px/1.55 system-ui,sans-serif}
main{width:min(1060px,93%);margin:28px auto 60px}h1,h2,h3,p{margin:0}p+p{margin-top:12px}
header{background:#102f39;color:white;padding:clamp(22px,4vw,48px);border-radius:19px}
.tag,small,label{font:600 12px/1.5 Consolas,monospace;text-transform:uppercase;letter-spacing:1.1px}
.tag{color:#93efd3}h1{font-size:clamp(30px,5vw,58px);line-height:1.05;letter-spacing:-.045em;margin:22px 0}
header p{color:#dae6e6;max-width:720px}h2{font-size:26px;letter-spacing:-.03em;margin:34px 0 14px}
h3{font-size:17px;margin-bottom:10px}strong{font-weight:720}.metrics{display:grid;grid-template-columns:repeat(3,1fr);
gap:12px;margin:14px 0}article,section,details{border:1px solid #d6dfda;background:white;border-radius:12px}
article,section{padding:20px}article b{display:block;font-size:32px;letter-spacing:-.04em;color:#006556}
article span{font-size:14px}.grid{display:grid;grid-template-columns:1.25fr 1fr;gap:14px}
.row{display:grid;grid-template-columns:42px 1fr 82px;align-items:center;gap:8px;font-size:13px}
.row b{text-align:right}.track{height:11px;border-radius:4px;background:#edf0f1;overflow:hidden}
.track i{height:100%;display:block;background:#879da6}.rc3 i{background:#00836b}
.bars+.bars{margin-top:18px}.bars h3{font-size:15px;margin-bottom:3px}
.note{background:#fff1d5;border:0;border-left:5px solid #dc9642;padding:18px 20px;margin-top:16px;border-radius:5px}
section p{font-size:15px}summary{cursor:pointer;display:grid;grid-template-columns:1fr 92px 92px 80px;gap:6px;align-items:center;
padding:13px 15px;font-size:14px}summary b{color:#006556}summary span:first-child{overflow-wrap:anywhere}
summary span:first-child:before{content:"+ ";font-weight:750;color:#00836b}details[open] summary span:first-child:before{content:"− "}
details{margin:6px 0}details[open] summary{background:#e6f4ed;border-radius:12px 12px 0 0}
.inner{padding:14px 16px;overflow-wrap:anywhere;font-size:14px}.wrap{overflow:auto}table{border-collapse:collapse;
text-align:left;min-width:560px;width:100%;font-size:13px}td,th{padding:8px;border-bottom:1px solid #dbe4df}
a{color:#006556}input,select{background:white;color:#10353c;font:inherit;border:1px solid #b8cac7;border-radius:7px;
padding:10px;max-width:100%;min-width:0}input{flex:1}.filters{display:flex;gap:10px;margin:12px 0;align-items:center}
footer{font-size:13px;color:#42636a;margin-top:26px}code{font-size:.95em}
@media(max-width:710px){.grid,.metrics{grid-template-columns:1fr}.metrics{gap:6px}article{padding:10px 15px}
article b{font-size:23px;display:inline-block;min-width:105px}summary{grid-template-columns:1fr 1fr 1fr;padding:11px}
summary span:first-child{grid-column:1/-1;font-weight:650}.filters{flex-wrap:wrap}.filters input{flex-basis:100%}
main{margin-top:12px}section{padding:15px}h2{font-size:23px}}
@media print{body{background:white}header{color:black;background:white}header p,.tag{color:black}#explorer,.filters{display:none}}
</style></head><body><main>"""]
html.append(f"""<header><div class="tag">SBOMGuard &nbsp; / &nbsp; Phase 08 &nbsp; / &nbsp; Maven Central</div>
<h1>{new['exact']:,} of 1,000 planted<br>changes identified</h1>
<p>Two frozen versions checked identical edits on 100 previously unused CycloneDX 1.6 inventories.
Exact detection rose from {old['exact']/10:g}% to {new['exact']/10:g}% in this controlled test.</p></header>
<div class="metrics"><article><b>{new['clean']['Pass']} / 100</b><span>clean controls passed</span></article>
<article><b>{new['wrong']} / {sum(new['assignments'].values()):,}</b><span>incorrect assignments</span></article>
<article><b>{new['weak_focus']['ambiguous']} / 200</b><span>ambiguous targets left open</span></article></div>
<h2>Where the two versions differed</h2><div class="grid"><section>""")
names = dict(delete="Deleted dependency", redirect="Redirected dependency",
             dangling="Undefined reference", twin="Redirect to the other build")
for k, name in names.items():
    n = 100 if k == "twin" else 300
    html.append(f'<div class="bars"><h3>{name}</h3>')
    for cls, label, s in [("rc2", "RC2", old), ("rc3", "RC3", new)]:
        hits = s["by_case"][k]
        html.append(f'<div class="row {cls}">{label}<div class="track"><i style="width:{100*hits/n}%"></i></div>'
                    f'<b>{hits} / {n}</b></div>')
    html.append("</div>")
html.append(f"""</section><section><h3>How to read this result</h3>
<p>RC2 is Phase 06. RC3 is Phase 07. Both ran without supplied mappings. Credit required the right diagnostic,
reference and evidence for the changed link. An added link alone could not establish a redirect.</p>
<p>Each clean merge kept a real dependency and introduced a second build with the same package URL.
The original retained SHA-256 while its other hashes were dropped. RC3 used the remaining digest to identify the original build.</p>
<p>Each project contributed four distinct edges. Three underwent three separate edits each. The fourth pointed to the other build.</p></section></div>
<div class="note"><strong>Scope matters.</strong> The study deliberately exercises digest matching.
64 inventories have Apache repository labels. The 1,000 cases reuse 400 original edges, and the 63,162 assignments
reuse 5,742 known placements. These observations cannot predict performance across ecosystems.</div>
<h2>Independent checks</h2><div class="grid"><section><h3>With the distinguishing evidence removed</h3>
<p>Removing the original target’s source hashes made the two builds compatible. All 100 preserved and 100 redirected
links went to review. The verifier avoided guessing, and the 100 redirects remained unconfirmed. These probes are separate
from the 1,000 mutations.</p></section><section><h3>Two real inventories per merge</h3>
<p>{sum(p['verdict']=='Pass' for p in pairs)} of 50 clean combinations passed.
{sum(p['common_purls']>0 for p in pairs)} pairs shared package URLs. The verifier made
{sum(sum(p['assignments'].values()) for p in pairs):,} individual assignments with {sum(len(p['wrong']) for p in pairs)} wrong placements.
The other 2,058 occurrences were grouped by package.</p></section></div>
<h2>Explore the 100 inputs</h2><p>Choose an artifact to see all ten decisions and the edited dependency slots.
The original SBOM links open Maven Central.</p>
<div class="filters"><input id="query" type="search" placeholder="Filter by artifact, group or repository" aria-label="Find an artifact">
<select aria-label="Repository family" id="family"><option value="">All repositories</option><option value="apache">Apache</option>
<option value="other">Other organizations</option></select><output id="count" aria-live="polite">100 results</output></div>
<div id="explorer">""")
for r, p in sorted(zip(source, data["projects"]), key=lambda item:item[0]["id"].split(":")[1]):
    name = escape(r["id"].split(":")[1])
    family = "apache" if r["repo"].startswith("apache/") else "other"
    trials = p["trials"][1:11]
    hits = [sum(t[k]["exact"] for t in trials) for k in ("baseline", "candidate")]
    html.append(f"""<details data-family="{family}" data-term="{escape((r['id']+' '+r['repo']).lower())}">
<summary><span>{name}</span><span>{r['edges']} links</span><span>RC2 {hits[0]}/10</span><b>RC3 {hits[1]}/10</b></summary>
<div class="inner"><p><a href="{escape(r['url'])}" rel="noreferrer">{escape(r['id'])}</a> · {r['nodes']} nodes · {escape(r['repo'])}</p>
<p>SHA-256 <code>{r['sha256']}</code></p><div class="wrap"><table><thead><tr><th>Mutation</th><th>Source pointer</th><th>RC2</th><th>RC3</th></tr></thead><tbody>""")
    for t in trials:
        e = t["edit"]
        label = names[e["case"]] + (" *" if e.get("companion_fallback") else "")
        html.append(f"<tr><td>{label}</td><td><code>{escape(e['declaration'])}/dependsOn/{e['index']}</code></td>")
        for key in ("baseline", "candidate"):
            html.append("<td>" + ("Exact" if t[key]["exact"] else "Miss") + "</td>")
        html.append("</tr>")
    html.append("</tbody></table></div></div></details>")
html.append("""</div><footer>* The caller already depended on every available real alternative. Twenty ordinary redirects
used the companion build. The page summarizes the artifacts and scores. The full evidence ledger ships with the study.</footer>
<script>
const q=document.querySelector('#query'), f=document.querySelector('#family');
function filterRows(){
 let n=0;
 for(const row of document.querySelectorAll('details')){
 row.hidden=!(row.dataset.term.includes(q.value.trim().toLowerCase())&&(!f.value||f.value===row.dataset.family));
 if(!row.hidden)n++;
 }
 document.querySelector('#count').textContent=n+' results';
}
q.addEventListener('input',filterRows);f.addEventListener('change',filterRows);
</script></main></body></html>""")
Path(sys.argv[1]).write_bytes("".join(html).encode())
