"""Recalculate public counts and create a standalone case explorer."""
import argparse
from collections import Counter
from html import escape
import json
from pathlib import Path

from phase09_run import HERE, sha, require
from phase11_labels import read
from phase13_score import totals


def audit():
    lock = read(HERE/"phase13-lock.json")
    for name, digest in lock.items():
        require(sha(HERE/name) == digest, name)
    freeze, candidate = [read(HERE/("phase13-"+n+".json")) for n in ("freeze","candidate")]
    for name, digest in candidate["files"].items():
        require(sha(HERE.parent/name) == digest, name)
    c, labels, rows, results = [read(HERE/("phase13-"+n+".json"))
                                for n in ("sources","labels","cases","results")]
    require(results["binaries"] == [freeze["binary"],candidate["binary"]], "Release mismatch")
    require(labels["cohort"] == lock["phase13-sources.json"] and
            results["labels"] == lock["phase13-labels.json"], "Input digest")
    sources = {r["id"]:r for r in c["inputs"]}
    require(len(sources) == len({r["hash"] for r in sources.values()}) == 100, "Inputs")
    require(Counter(x for pair in c["pairs"] for x in pair) == Counter(sources.keys()), "Reused input")
    mix = Counter(tuple(sorted(sources[k]["ecosystem"] for k in pair)) for pair in c["pairs"])
    require(len(mix) == 10 and set(mix.values()) == {5} and all(x!=y for x,y in mix), "Pairs")
    require(len(rows) == len({r["file"] for r in rows}), "Duplicate case")
    require(sum(r["real"] for r in rows) == 700, "Merger count")
    for r,tag in zip(rows, labels["cases"], strict=True):
        require(all(r[k] == tag[k] for k in ("mode","file","left","right","scope")), "Case alignment")
        if r["scope"] == "scored":
            require(r["tp"]+r["fn"] == len(tag["truth"]) and r["actual"] == bool(tag["truth"]),
                    "Changed denominator")
        else:
            require("tp" not in r and "truth" not in tag, "Unscored case")
        if r["strict"] == 1 and r["graph"] == 0:
            require(r["actual"] is False and set(r["codes"]) == {"SG007"} and r["verdict"] == "Review",
                    "Unsafe graph exception")
    require(all(results[k] == data for k,data in totals(rows).items()), "Changed counts")
    facts = read(HERE/"phase13-audit.json")
    require(facts["isolated_enrichment"]+facts["rpm_epoch"] == results["controls"]["events"]["fn"]
            and facts["go_retained_but_unreachable"]+facts["unscoped_expect_missing"] ==
            results["real"]["events"]["tp"], "Study breakdown")
    return c, rows, results


def pct(n):
    return "—" if n is None else f"{n*100:.2f}%"


def table(groups):
    entries = []
    for key, data in groups.items():
        e = data["events"]
        entries.append(f'<tr><th>{escape(key)}</th><td>{data["scored"]}/{data["n"]}</td>'
                       f'<td>{e["tp"]:,}/{e["tp"]+e["fn"]:,}</td><td>{pct(e["recall"])}</td>'
                       f'<td>{data["strict"]["all"]} → {data["graph"]["all"]}</td></tr>')
    return ("<div class=scroll><table><thead><tr><th>Group</th><th>Scored</th><th>Hits / expected</th>"
            "<th>Recall</th><th>Blocks¹</th></tr></thead><tbody>"+"".join(entries)+"</tbody></table></div>")


def render():
    c, rows, r = audit()
    real, ctrl = r["real"], r["controls"]
    clean = ctrl["by_mode"]["clean"]
    data = [[x["file"], x["ecosystems"], x["generators"], x["real"], x["scope"], x["verdict"],
             x["strict"], x["graph"], x.get("tp",0), x.get("fn",0), x.get("fp",0), x["reason"],
             x.get("missed_examples",[]), x.get("extra_examples",[]), x["codes"]] for x in rows]
    tables = {"Real mergers":real["by_mode"],"Controls":ctrl["by_mode"],
              "Ecosystems · controls":ctrl["ecosystems"],"Generators · controls":ctrl["generators"],
              "Ecosystems · real":real["ecosystems"],"Generators · real":real["generators"]}
    values = {"N":str(len(rows)), "CN":str(ctrl["n"]), "RC":pct(ctrl["events"]["recall"]),
              "NEW":str(clean["graph"]["all"]), "OLD":str(clean["strict"]["all"]),
              "FN":str(ctrl["events"]["fn"]), "FP":str(real["events"]["fp"]+ctrl["events"]["fp"]),
              "SCORED":str(real["scored"]), "MISSED":str(ctrl["outputs"]["fn"]),
              "CHECKED":f'{ctrl["assignments"]:,}', "WRONG":str(ctrl["wrong"]),
              "OVERVIEW":table({"Real mergers":real,"Controls":ctrl}),
              "TABLES":json.dumps({k:table(v) for k,v in tables.items()}),
              "ROWS":json.dumps(data,separators=(",",":")).replace("<","\\u003c")}
    page = PAGE
    for k,v in values.items():
        page = page.replace("@"+k+"@",v)
    return page

PAGE = """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SBOMGuard · Phase 13 cross-ecosystem study</title>
<style>
*{box-sizing:border-box}body{margin:0;color:#183335;background:#f4f5ef;font:16px/1.52 system-ui,sans-serif}
main,header>div{max-width:1090px;margin:auto;padding:33px 28px}
header{background:#103638;color:white;border-top:5px solid #90e1bb}
small{font:600 12px monospace;letter-spacing:1.5px;text-transform:uppercase;color:#94e7c5}
h1,h2{font:normal 31px/1.12 Georgia,serif;margin:13px 0}h1{font-size:clamp(37px,5vw,58px);letter-spacing:-1.4px}
p{color:#435e5d;max-width:85ch;margin:12px 0}header p{color:#dae9e8}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:20px;margin-top:27px}
.stats div{border-top:1px solid #547676;padding-top:10px;color:#bee2d4;font-size:14px}
.stats b{display:block;color:white;font-size:32px;font-weight:650;letter-spacing:-1px}
section{background:white;border:1px solid #d6e0da;border-radius:10px;margin-bottom:18px;padding:24px}
section h2{margin-top:0}table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}
th,td{text-align:right;padding:10px 7px;border-bottom:1px solid #deebe3;white-space:nowrap}
th:first-child{text-align:left}thead{color:#455f60;background:#eff6f1;font-size:14px}
#caption{font-size:14px}.scroll{overflow-x:auto}#counts,summary strong{color:#006242;font-weight:650}
.note{border-left:5px solid #cd794c}#bar{display:flex;gap:10px;flex-wrap:wrap}
select,input{font:inherit;background:white;color:inherit;border:1px solid #98b0aa;padding:10px;border-radius:6px;max-width:100%}
input{flex:1 1 175px;min-width:0}#table{margin-top:13px}#list{max-height:60vh;overflow:auto}
summary{cursor:pointer}summary strong{float:right;margin-left:8px}
details{border-top:1px solid #d7e4dc;padding:11px 5px;font-size:14px;overflow-wrap:anywhere}pre{white-space:pre-wrap;font-size:13px}
code{font-size:.94em}footer{color:#526968;font-size:14px}
@media(max-width:700px){.stats{grid-template-columns:1fr 1fr}section{padding:15px}
main,header>div{padding:23px 13px}td,th{font-size:13px;padding:9px 6px}
table,tbody{display:block}thead{display:none}tr{display:grid;grid-template-columns:1fr 1fr;border-bottom:1px solid #bed6cd}
th:first-child{grid-column:1/-1;background:#eff6f1;white-space:normal}td{text-align:left;border:0}
td:before{display:block;color:#466460;font-size:12px}
td:nth-child(2):before{content:"Scored"}td:nth-child(3):before{content:"Hits / expected"}
td:nth-child(4):before{content:"Recall"}td:nth-child(5):before{content:"Strict → graph blocks"}select,input{width:100%}
summary strong{float:none;display:block;margin:0}h2{font-size:26px}.stats b{font-size:27px}}
</style><header><div><small>SBOMGuard &nbsp; / &nbsp; Phase 13 &nbsp; · &nbsp; RC5 and RC6</small>
<h1>Across five ecosystems</h1>
<p>100 unseen inventories from Trivy, Syft and CycloneDX npm. Each project appears in one pair. Five pairs cover each of the ten ecosystem combinations.</p>
<div class="stats"><div><b>@SCORED@ / 700</b>Scorable merger outputs</div>
<div><b>@RC@</b>Controlled path recall</div><div><b>@FP@</b>False path claims</div>
<div><b>@OLD@ → @NEW@</b>Clean blocks out of 50</div></div>
</div></header><main>
<section><h2>Observed changes and controlled tests</h2>
@OVERVIEW@
<p>Both versions found all 120 real losses across 105 outputs. All occurred in sbomasm modes. There were no real gains to score. One graph had duplicate IDs and was withheld.</p>
<p>Both versions returned identical findings, mappings and standard exit decisions. The new <code>--strict=graph</code> option allows identity-only review when the original declaration graph can be verified in full.</p>
<p>We found @WRONG@ incorrect assignments among @CHECKED@ explicit placements in @CN@ controls. Both strict policies blocked every real output. The reduction in blocks applies to clean controls only. Known placements apply only to the controls. The merger study compares declared reachability.</p></section>
<section><h2>Explore the results</h2>
<select id="slice" aria-label="Breakdown"></select><div id="table"></div>
<p id="caption">¹ Blocks show strict → strict graph. Hits count unique changes in a root’s reachable versioned package URLs. A dash means there were no expected changes. Scroll wide tables sideways.</p></section>
<section class="note"><h2>Where the evidence stops</h2>
<p>All 20 Syft inventories in this study contain internal dependencies but no links from the metadata root. Adding a version to these roots accounted for 151 of the 155 missed controlled changes. Two RPM packages account for the other four misses across two controls. A root with no declared route limits what the verifier can infer.</p>
<p>A real path negative may have other problems. The clean controls measure policy noise directly. A graph exception keeps the Review verdict and makes no claim about build identity.</p></section>
<section><h2>Inspect all @N@ cases</h2>
<div id="bar"><select id="group" aria-label="Dataset"><option value="all">All cases</option><option value="real">Real mergers</option><option value="control">Controls</option></select>
<select id="filter" aria-label="Outcome"><option value="all">All outcomes</option><option value="positive">Expected change</option>
<option value="miss">Missed relationships</option><option value="extra">False claims</option><option value="allowed">Graph exceptions</option>
<option value="held">Unscored</option></select>
<input id="query" type="search" aria-label="Project, generator or mode" placeholder="Find project, generator or mode"></div>
<p id="counts" aria-live="polite"></p><div id="list"></div></section>
<footer>50 pairs · Seven merger modes in both orders · Repeated runs share inputs and are correlated. The results apply to this sample.</footer>
</main><script>
const rows=@ROWS@,tables=@TABLES@, $=k=>document.getElementById(k);
for(const name of Object.keys(tables))$('slice').add(new Option(name,name));
function table(){$('table').innerHTML=tables[$('slice').value]}
function update(){
 const nodes=document.createDocumentFragment(),f=$('filter').value,g=$('group').value;
 let n=0,correct=0,missed=0,extra=0;
 for(const [file,eco,gen,real,scope,verdict,s,graph,tp,fn,fp,why,miss,extras,codes] of rows){
  const held=scope!=='scored';
  if(g!=='all'&&real!==(g==='real')||f==='positive'&&!(tp+fn)||f==='miss'&&!fn||f==='extra'&&!fp||
    f==='held'&&!held||f==='allowed'&&!(s===1&&graph===0)||
    !(file+' '+eco+' '+gen).toLowerCase().includes($('query').value.toLowerCase().trim()))continue;
  const d=document.createElement('details'),h=document.createElement('summary'),delta=document.createElement('strong'),text=document.createElement('pre');
  delta.textContent=held?'Unscored':(tp+fn?tp+' of '+(tp+fn)+' found':'Path negative');
  h.append(delta,file.replace('.json','').replaceAll('_',' · '));
  text.textContent=[eco+'  /  '+gen,verdict+'  ·  strict '+s+'  ·  graph '+graph,why,
    Object.entries(codes).map(([k,v])=>k+' × '+v).join('  ')||'No findings',
    ...miss.map(x=>'Missed  '+x.join('  ')),...extras.map(x=>'Extra  '+x.join('  '))].join('\\n');
  d.append(h,text);nodes.append(d);n++;correct+=tp;missed+=fn;extra+=fp;
 }
 $('list').replaceChildren(nodes);$('list').scrollTop=0;
 $('counts').textContent=n+' cases · '+correct+' hits · '+missed+' missed · '+extra+' false';
}
$('slice').onchange=table;$('filter').onchange=$('group').onchange=$('query').oninput=update;table();update()
</script></html>"""


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("output",type=Path)
    ap.parse_args().output.write_bytes(render().encode())
