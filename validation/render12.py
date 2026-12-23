"""Validate the public count ledger and render the Phase 12 paired comparison."""
import argparse
import json
from pathlib import Path

from phase09_run import HERE, require, sha
from phase11_labels import read
from phase11_score import aggregate


def verified():
    data = read(HERE / "phase12-results.json")
    c = read(HERE / "phase11-sources.json")
    labels = read(HERE / "phase11-labels.json")
    freeze = read(HERE / "phase12-freeze.json")
    require(data["rc5"] == freeze["binary"] and data["rc4"] == read(HERE / "phase11-freeze.json")["binary"]
            and data["labels"] == freeze["labels"] == sha(HERE / "phase11-labels.json")
            and labels["cohort"] == sha(HERE / "phase11-sources.json"), "Study lock")
    for name, digest in freeze["files"].items():
        require(sha(HERE.parent / name) == digest, name)
    old = read(HERE / "phase11-cases.json")
    new = read(HERE / "phase12-cases.json")
    prior = read(HERE / "phase11-results.json")
    for cases, summary in [(old, prior), (new, data)]:
        require(len(cases) == 945 and all(summary[k] == v for k,v in aggregate(cases,c).items()), "Totals")
    for a,b,label in zip(old, new, labels["cases"], strict=True):
        for k in ("file", "mode", "scope", "left", "right"):
            require(a[k] == b[k] == label[k], "Misaligned rows")
        if label["scope"] == "scored":
            require(a["tp"] + a["fn"] == b["tp"] + b["fn"] == len(label["truth"]), "Denominator")
            require(b["tp"] - a["tp"] == b["recovered"] - b["regressed"], "Pair difference")
        else:
            require("tp" not in b and "truth" not in label, "Unscored count")
    for field in ("recovered", "regressed"):
        require(sum(r.get(field,0) for r in new) == data["checks"][field], field)
    return old, new, prior, data


def render():
    old, new, prior, data = verified()
    rows = []
    for name, group in [("Real mergers", None), ("Added dependencies", "gain"), ("Cut links", "loss"),
                        ("Removed packages", "removal"), ("Added root version", "enriched")]:
        a,b = [x["real"] if not group else x["interventions"][group] for x in (prior, data)]
        left, right = a["events"], b["events"]
        n = right["tp"] + right["fn"]
        rows.append(f'<tr><th>{name}</th><td>{left["tp"]:,} / {n:,}</td><td>{right["tp"]:,} / {n:,}</td>'
                    f'<td>+{right["tp"]-left["tp"]:,}</td></tr>')
    pairs = [[r["left"], r["right"], r["mode"], r["real"], a.get("tp"), r.get("tp"), r.get("fn"),
              r.get("fp"), r["verdict"], r["default"], r["strict"], a.get("missed_examples", []),
              r["codes"]] for a,r in zip(old,new)]
    return PAGE.replace("@TABLE@", "".join(rows)).replace("@DATA@", json.dumps(pairs).replace("<","\\u003c"))


PAGE = """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SBOMGuard · Phase 12 paired replay</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f6f6f1;color:#142d35;font:16px/1.5 system-ui,sans-serif}
header{background:#102e38;color:white;border-top:5px solid #80dfbb}
main,header>div{max-width:1000px;margin:auto;padding:32px 25px}
small{letter-spacing:1.6px;color:#96ebc7;font:600 13px monospace}
h1,h2{font:normal 32px/1.12 Georgia,serif;margin:15px 0}h1{font-size:clamp(36px,5vw,59px);letter-spacing:-1px}
p{max-width:80ch;margin:10px 0;color:#435b62}header p{color:#dcece9}
section{background:white;border:1px solid #d7e1df;border-radius:10px;padding:22px;margin-bottom:18px}
section h2{margin-top:0}table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}
td,th{text-align:right;border-bottom:1px solid #dde5e1;padding:11px 6px}th:first-child{text-align:left}
td:last-child,#count{color:#006849;font-weight:bold}thead{background:#edf4f0;color:#385a55}
.note{border-left:5px solid #db8044}#bar{display:flex;gap:9px;flex-wrap:wrap}
input,select{padding:10px;font:inherit;color:inherit;border:1px solid #91aaa6;border-radius:6px;background:white;max-width:100%}
input{min-width:0;flex:1}#ledger{max-height:60vh;overflow:auto}details{border-top:1px solid #d2dfda;font-size:14px;padding:10px 5px;overflow-wrap:anywhere}
summary{cursor:pointer}b{float:right;color:#00795b}pre{white-space:pre-wrap;font-size:13px}
@media(max-width:650px){section{padding:15px}main,header>div{padding:23px 12px}th,td{font-size:13px;padding:9px 3px}
input,select{width:100%;flex:auto}b{float:none;display:block}h2{font-size:26px}}
</style><header><div><small>SBOMGUARD &nbsp; / &nbsp; PHASE 12 &nbsp; · &nbsp; RC4 → RC5</small>
<h1>510 missed relationships recovered</h1>
<p>RC5 found every labeled change in 106 improved cases and retained every prior hit. Both versions ran against the same 945 files. We used this dataset to develop RC5, so this replay measures regression performance.</p>
</div></header><main>
<section><h2>What changed?</h2>
<table><thead><tr><th>Changed paths</th><th>RC4</th><th>RC5</th><th>Gain</th></tr></thead><tbody>@TABLE@</tbody></table>
<p>RC5 caught all 196 affected merger outputs, up from 192. Four HTTPD and Memcached outputs account for 80 recovered gains and 56 recovered losses. All 64 outputs with broken references remain outside path scoring.</p>
<p>In 45 controls, the merged root gained a version. RC5 required a unique candidate and an unchanged, source-specific descendant before comparing paths.</p></section>
<section class="note"><h2>Zero observed false path alerts</h2>
<p>Neither version flagged any of 440 negative merger outputs or 50 clean controls for changed reachability. All 53,352 explicit control placements were correct. Every component mapping stayed identical between versions.</p>
<p>Strict policy still blocked 49 of 50 clean controls for unresolved identity. All real mixed-ecosystem outputs were negatives. The controlled cases provide the positive mixed-ecosystem tests.</p></section>
<section><h2>Compare the paired results</h2><div id="bar">
<select id="filter" aria-label="Outcome"><option value="improved">Improved cases</option><option value="all">All cases</option>
<option value="negative">Path negatives</option><option value="held">Unscored</option></select>
<select id="group" aria-label="Dataset"><option value="all">All datasets</option><option value="real">Real mergers</option>
<option value="control">Controls</option></select><input id="search" type="search" aria-label="Filter by project or mode" placeholder="Search project or mode"></div>
<p id="count" aria-live="polite"></p><div id="ledger"></div></section>
<p>Frozen Phase 11 labels · Versioned PURL reachability within module boundaries · Default and strict exit statuses checked independently</p></main>
<script>
const rows=@DATA@, $=id=>document.getElementById(id);
function update(){
 const nodes=document.createDocumentFragment();let n=0,total=0;
 for(const [a,b,m,real,x,y,miss,fp,verdict,d,s,ex,codes] of rows){
  const f=$('filter').value,g=$('group').value;
  const title=a+' + '+b+' · '+m;
  if(g!=='all'&&real!==(g==='real')||f==='improved'&&!(y>x)||f==='held'&&y!==null||
    f==='negative'&&!(y===0&&miss===0)||!title.includes($('search').value.trim().toLowerCase()))continue;
  const node=document.createElement('details'),summary=document.createElement('summary'),
    delta=document.createElement('b'),text=document.createElement('pre');
  delta.textContent=y===null?'Unscored':x+' → '+y+' hits';
  summary.append(delta,title);
  text.textContent=[verdict+' · default exit '+d+' · strict exit '+s,
   y===null?'Broken references':miss+' missed · '+fp+' false positives',
   Object.entries(codes).map(([k,v])=>k+' × '+v).join('   '),
   ...ex.map(item=>'Previously missed  '+item.join('  '))].join('\\n');
  node.append(summary,text);nodes.append(node);n++;total+=y-x;
 }
 $('ledger').replaceChildren(nodes);$('ledger').scrollTop=0;
 $('count').textContent=n+' cases · '+total+' additional correct findings';
}
$('filter').onchange=$('group').onchange=$('search').oninput=update;update()
</script></html>"""


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("output", type=Path)
    ap.parse_args().output.write_bytes(render().encode())
