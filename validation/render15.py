"""Build the self-contained Phase 15 explorer after the public count audit."""
import argparse
import json
from pathlib import Path
from audit15 import check
from render14 import PAGE as PREVIOUS

STYLE = PREVIOUS.split("<style>")[1].split("</style>")[0]
PAGE = """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SBOMGuard · Phase 15 holdout</title><style>STYLE
h1{max-width:890px}article strong{font-size:20px}section{margin:24px 0}article p{margin:8px 0 0}
label{display:block;margin:10px 0 0}i{margin:3px 0 7px}.pair{font-size:14px}td:first-child{max-width:340px}
</style><main><header>Verox / SBOMGuard <span>Phase 15 · Frozen RC7</span></header>
<h1>Every labeled change detected. A review burden remains.</h1>
<p>150 held-out projects · 200 cross-ecosystem pairs · 2,000 controlled mutations · 600 negative controls. These results describe constructed merges. Project pairs recur across interventions.</p>
<section><article><small>Root-to-package changes</small><b>11,883 / 11,883</b>
8,381 gains and 3,502 losses traced to declared paths. No false path alerts in the 600 controls.
<br><br><small>Occurrence placement</small><strong>96.55% assigned</strong>
<i style="--v:96.55%"></i>Zero wrong assignments in 1,004,421 selections. RC7 left all 200 disputed copies unresolved.</article>
<article><small>Clean unions blocked by policy</small><b>82 / 200 in graph mode</b>
<label>Default · 0%</label><i style="--v:0%"></i><label>Bare strict · 100%</label><i class="old" style="--v:100%"></i>
<label>Graph · 41%</label><i style="--v:41%"></i><label>Assembly · 41%</label><i style="--v:41%"></i></article></section>
<aside><strong>A detection and a blocked build are different outcomes.</strong> Default policy would allow 784 changed outputs marked Review. Both tested graph policies blocked all 2,000 changed outputs and 360 path-negative controls. Default and bare strict are derived from verdicts.</aside>
<h2>Inspect the 2,600 cases</h2>
<nav><input id="q" type="search" placeholder="Project, pair or case" aria-label="Search">
<select id="mode" aria-label="Intervention"><option value="">All interventions</option></select>
<select id="filter" aria-label="Decision"><option value="all">All cases</option><option value="miss">Default allows a change</option>
<option value="review">Path-negative block</option><option value="clean">Clean union blocked</option>
<option value="isolate">Isolated root</option><option value="context">Context selection</option></select>
<span id="count" aria-live="polite"></span></nav>
<div><table><thead><tr><th>Source projects</th><th>Case</th><th>Paths hit</th><th>Assigned</th><th>Verdict</th><th>Graph</th></tr></thead><tbody id="rows"></tbody></table></div>
<footer><button id="prev">Previous</button><span id="page"></span><button id="next">Next</button></footer>
<p>Each case lists the project pair, intervention and case ID. Assignment counts include only explicitly selected occurrences. Graph and assembly decisions agreed on this cohort. The holdout excludes containers and real merger runs.</p></main>
<script>
const data=DATA,$=id=>document.getElementById(id);let page=0;
for(const m of [...new Set(data.map(x=>x[1]))].sort())$('mode').add(new Option(m,m));
function render(){
 const q=$('q').value.toLowerCase(),f=$('filter').value,m=$('mode').value;
 const res=data.filter(([name,k,id,tp,occ,v,g,i,c])=>(name+' '+id+' '+k).toLowerCase().includes(q)&&(!m||k===m)&&
 ({all:true,miss:tp&&v==='Review',review:!tp&&g,clean:k==='clean'&&g,isolate:i,context:c})[f]);
 $('count').textContent=res.length+' cases';$('rows').replaceChildren();
 for(const [name,k,id,tp,occ,v,g] of res.slice(page*12,page*12+12)){
 const tr=document.createElement('tr');for(const val of [name,id+' '+k,tp,occ,v,g?'Block':'Allow']){
 const cell=document.createElement('td');cell.textContent=val;if(val==='Allow')cell.className='pass';tr.append(cell)}$('rows').append(tr)}
 $('prev').disabled=!page;$('next').disabled=12*(page+1)>=res.length;
 $('page').textContent=res.length?'Page '+(page+1)+' of '+Math.ceil(res.length/12):'No matching cases';
}
for(const id of ['q','filter','mode'])$(id).oninput=()=>{page=0;render()};
$('prev').onclick=()=>{page--;render()};$('next').onclick=()=>{page++;render()};render();
</script></html>"""


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("output",type=Path)
    args = ap.parse_args()
    cohort, cases, results = check()
    names = {x["id"]:x["source"].split("@")[0] for x in cohort["inputs"]}
    rows = [[names[r["left"]]+" + "+names[r["right"]],r["mode"],r["file"][:7],r["tp"],
             str(r["assignments"])+"/"+str(r["occurrences"]),r["verdict"],r["graph"],r["isolated"],
             r["context_selections"]] for r in cases]
    payload = json.dumps(rows,separators=(",",":")).replace("<",r"\u003c")
    args.output.write_text(PAGE.replace("STYLE",STYLE).replace("DATA",payload),encoding="utf8",newline="\n")
