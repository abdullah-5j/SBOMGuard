"""Recount public paired results and generate a self-contained interactive study."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def read(name):
    return json.loads((HERE / name).read_bytes())


def require(ok, what):
    if not ok:
        raise ValueError(what)


def audit():
    lock = read("phase14-candidate.json")
    for path, digest in lock["files"].items():
        require(sha256((HERE.parent / path).read_bytes()).hexdigest() == digest, path)
    d = read("phase14-results.json")
    require(d["labels"] == lock["labels"] == sha256((HERE/"phase13-labels.json").read_bytes()).hexdigest()
            and d["binaries"] == [read("phase13-candidate.json")["binary"], lock["binary"]], "Freeze")
    rows = read("phase14-cases.json")
    old = {r["file"]: r for r in read("phase13-cases.json")}
    labels = {r["file"]: r for r in read("phase13-labels.json")["cases"]}
    require(len(rows) == len(old) == d["same_mappings"] == 945 and d["invocations"] == 4725 and
            {r["file"] for r in rows} == set(old) == set(labels), "Cohort")
    for r in rows:
        name = r["file"]
        b = old[name]
        require(r["prior_tp"] == b.get("tp", 0) and r["prior_graph"] == b["graph"]
                and all(r[k] == b[k] for k in ["real", "scope", "default", "strict", "left", "right", "mode"])
                and r["assembly"] <= r["graph"] <= b["graph"] <= r["strict"], name)
        if r["scope"] != "scored":
            require(r["assembly"] and r["duplicates"] == r["duplicate_hits"] == 6, name)
            continue
        require(r["tp"] == len(labels[name]["truth"]) == r["prior_tp"] + r["added"]
                and r["actual"] == r["predicted"] == bool(r["tp"]) and (not r["actual"] or r["assembly"])
                and not any(r.get(k) for k in ["fp", "fn", "invalid", "wrong", "wrong_roots", "unsupported"]), name)
    for real, key, size in [(True, "real", 700), (False, "controls", 245)]:
        part = [r for r in rows if r["real"] == real]
        result = d[key]
        require(len(part) == result["n"] == size and result["events"]["tp"] == sum(r.get("tp", 0) for r in part), key)
        for k in ["default", "strict", "graph", "assembly"]:
            require(result[k]["all"] == sum(r[k] for r in part), k)
        for k in ["prior_tp", "root_checks", "added", "isolated", "assignments", "omitted_leaves"]:
            require(result[k] == sum(r.get(k, 0) for r in part), k)
    guards = read("phase14-guards.json")
    require({g["file"] for g in guards["challenges"] if g["exit"] == 1}
            == {r["file"] for r in rows if r["strict"] > r["assembly"]}, "Guard coverage")
    require(Counter(g["mode"] for g in guards["matches"]) == {m: 34 for m in ["asm-flat", "asm-hier", "asm-assembly"]}, "Scope")
    tests = read("phase14-namespace.json")["rows"]
    require(len(tests) == 42 and sum(bool(x["missing"]) for x in tests) == 24, "Namespace")
    return rows


PAGE = """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SBOMGuard • Phase 14 paired study</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f6f7f4;color:#152b30;font:16px/1.55 system-ui,sans-serif}
main{max-width:1120px;margin:auto;padding:40px 5%}header,article{display:flex;gap:20px;justify-content:space-between;align-items:center}
header,small,th{font:600 12px/1.5 ui-monospace,monospace;text-transform:uppercase;letter-spacing:.08em}header{border-bottom:2px solid;padding-bottom:18px}
h1{font-size:clamp(34px,5vw,58px);letter-spacing:-.045em;line-height:1.04;max-width:790px;margin-bottom:14px}
p{max-width:790px;margin:12px 0 25px}section{display:grid;grid-template-columns:1fr 1fr;gap:18px}
article{display:block;background:white;border:1px solid #d6e0db;border-radius:14px;padding:22px}
b{display:block;font-size:32px;letter-spacing:-.04em}i{display:block;background:#d5e0e1;height:9px;border-radius:10px;margin:9px 0 12px;overflow:hidden}
i:before{content:"";display:block;height:100%;width:var(--v);background:#137363}i.old:before{background:#718c98}
aside{border-left:4px solid #de9b33;background:#fff3dc;padding:17px 22px;margin:22px 0 32px}
h2{margin:34px 0 8px}select,input,button{border:1px solid #aac2bf;background:white;font:inherit;color:inherit;border-radius:6px;padding:9px;max-width:100%}
nav,footer{display:flex;flex-wrap:wrap;align-items:center;gap:10px;margin:16px 0}button{cursor:pointer}button:disabled{opacity:.45}
div{overflow:auto}table{background:white;width:100%;text-align:left;border-collapse:collapse;font-size:14px}
td,th{padding:11px;border-bottom:1px solid #dae3df}th{color:#486569}td:first-child{min-width:225px;overflow-wrap:anywhere}
.pass{color:#076552;font-weight:650}footer{justify-content:space-between}span{color:#3b5d60}small{display:block}
@media(max-width:650px){section{grid-template-columns:1fr}main{padding-top:24px}header{font-size:10px}nav>*{width:100%}}
</style><main><header>SBOMGuard / Research <span>Phase 14 · RC6 → RC7</span></header>
<h1>155 more paths detected on the same 945 cases</h1>
<p>All recovered paths came from controls. The two releases made identical component assignments. This paired replay measures fixes on known data.</p>
<section><article><small>Controlled path recall</small><b>91.28% → 100%</b>
RC6 · 1,622 of 1,777<i class="old" style="--v:91.28%"></i>RC7 · 1,777 of 1,777<i style="--v:100%"></i>
151 paths from isolated file roots and four from split RPM epochs.</article>
<article><small>Real path losses detected</small><b>120 of 120</b>
RC6 · 105 changed outputs<i class="old" style="--v:100%"></i>RC7 · 105 changed outputs<i style="--v:100%"></i>
594 negatives had no false path claims. One output had duplicate IDs and was excluded.</article></section>
<aside><strong>102 losses involved npm scope.</strong> In 17 projects, sbomasm 2.1.3 retained @jest/expect and lost expect. The synthetic tests reproduced the collision in 24 of 24 matching cases.</aside>
<h2>What would block CI?</h2>
<p>Graph mode blocked 22 of 50 clean controls, down from 30. Assembly mode also let 224 real reviews through after verifying the wrapper and checking the omitted lists were empty. Both blocked every labeled change.</p>
<h2>Explore the replay</h2>
<nav><input type="search" id="q" aria-label="Search projects or modes" placeholder="Project or mode">
<select id="filter" aria-label="Cases"><option value="all">All cases</option><option value="plus">Recovered paths</option>
<option value="diff">Assembly exceptions vs graph</option><option value="clean">Clean controls</option><option value="changed">Changed real outputs</option><option value="broken">Broken references</option></select>
<span id="count" aria-live="polite"></span></nav>
<div><table><thead><tr><th>Project pair</th><th>Mode</th><th>RC6 hits</th><th>RC7 hits</th><th>Graph</th><th>Assembly</th></tr></thead><tbody id="rows"></tbody></table></div>
<footer><button id="prev">Previous</button><span id="page"></span><button id="next">Next</button></footer>
<p>Zero wrong assignments among 107,045 checked control placements. Ground truth for every real build is unavailable. Policy decisions are separate from path findings.</p></main>
<script>
const data=DATA, $=id=>document.getElementById(id);let page=0;
function render(){
 const q=$('q').value.toLowerCase(),f=$('filter').value;
 const results=data.filter(([name,mode,b,a,g,s,r])=>(name+' '+mode).toLowerCase().includes(q)&&
 ({all:true,plus:a>b,diff:g>s,clean:mode==='clean',changed:r&&a>0,broken:a===null})[f]);
 $('count').textContent=results.length+' cases';$('rows').replaceChildren();
 for(const [name,mode,b,a,g,s] of results.slice(page*12,page*12+12)){
 const tr=document.createElement('tr');for(const val of [name,mode,a===null?'—':b,a??'—',g?'Block':'Allow',s?'Block':'Allow']){
 const cell=document.createElement('td');cell.textContent=val;if(val==='Allow')cell.className='pass';tr.append(cell)}$('rows').append(tr)}
 $('prev').disabled=!page;$('next').disabled=12*(page+1)>=results.length;
 $('page').textContent=results.length?'Page '+(page+1)+' of '+Math.ceil(results.length/12):'No matching cases';
}
for(const id of ['q','filter'])$(id).oninput=()=>{page=0;render()};
$('prev').onclick=()=>{page--;render()};$('next').onclick=()=>{page++;render()};render();
</script></html>"""


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    rows = audit()
    data = [[r["left"]+" + "+r["right"], r["mode"], r["prior_tp"], r.get("tp"), r["graph"],
             r["assembly"], r["real"]] for r in rows]
    payload = json.dumps(data, separators=(",", ":")).replace("<", r"\u003c")
    args.output.write_text(PAGE.replace("DATA", payload), encoding="utf8", newline="\n")
    print("Audited", len(rows), "paired cases")
