"""Render a self-contained study and searchable case ledger."""
import argparse
import json
from pathlib import Path

from phase09_run import HERE
from phase11_labels import read


def render():
    results = read(HERE / "phase11-results.json")
    rows = read(HERE / "phase11-cases.json")
    stats = results["real"]

    def table(entries):
        parts = []
        for name, m in entries:
            n = m["tp"] + m["fn"]
            rate = f'{100*m["tp"]/n:.2f}%' if n else "—"
            parts.append(f'<tr><td>{name}</td><td>{m["tp"]:,} / {n:,}</td><td>{rate}</td></tr>')
        return "".join(parts)

    controls = results["interventions"]
    return PAGE.replace("@SOURCES@", table(results["by_source"].items())).replace(
        "@INTERVENTIONS@", table([(name, controls[k]["events"]) for k,name in [
            ("gain", "Added link"), ("loss", "Lost links"), ("removal", "Removed package"),
            ("enriched", "Added link + root version")]])).replace(
        "@HITS@", f'{stats["events"]["tp"]:,}').replace("@DATA@", json.dumps(rows, separators=(",", ":"))
        .replace("<", "\\u003c"))


PAGE = """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SBOMGuard · Phase 11 holdout study</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f4f5f1;color:#142c31;font:16px/1.48 system-ui,sans-serif}
header{background:#102d34;color:white;border-top:6px solid #86debe}main,header>div{max-width:1100px;margin:auto;padding:36px 26px}
small,h3,summary,b,td+td,#count{font-variant-numeric:tabular-nums}small,h3{font:bold 12px/1.6 ui-monospace,monospace;letter-spacing:1.3px;text-transform:uppercase}
small{color:#94e5c6}h1{font:normal clamp(34px,5vw,62px)/1.07 Georgia,serif;letter-spacing:-1px;margin:23px 0 16px}
h2{font:normal 30px/1.15 Georgia,serif;margin:0 0 16px}p{max-width:76ch;margin:9px 0}
header p{color:#d8e8e6}.grid,.number{display:grid;grid-template-columns:1fr 1fr;gap:18px}.number{grid-template-columns:repeat(4,1fr);margin:32px 0 0}
.number>div{border-top:1px solid #56747b;padding-top:12px}.number b{display:block;font-size:clamp(26px,4vw,39px);letter-spacing:-.8px}.number span{color:#bce2d9;font-size:14px}
section,article{background:white;border:1px solid #d9dfda;border-radius:9px;padding:24px;min-width:0}
section{margin-top:18px}h3{color:#07634e;margin:0 0 12px}table{width:100%;font-size:15px;border-collapse:collapse;margin-bottom:14px}
th,td{border-bottom:1px solid #dde5df;text-align:right;padding:9px 0 9px 6px}th{font-size:12px;color:#556668}td:first-child,th:first-child{text-align:left;padding-left:0}
article p,section p,footer{font-size:15px;color:#43585e}.warning{border-left:5px solid #d27542}
#filters{display:flex;gap:10px;flex-wrap:wrap;margin:19px 0 10px}select,input{font:inherit;color:inherit;background:white;border-radius:5px;padding:9px;min-width:0;max-width:100%;border:1px solid #9aadad}input{flex:1 1 185px}
summary{cursor:pointer;overflow-wrap:anywhere;font-size:14px;padding:11px 0}summary strong{float:right;color:#00654f;margin-left:10px}
details{border-top:1px solid #dae1dc}details.miss strong{color:#a63b0e}details p{margin:0 0 15px;overflow-wrap:anywhere;font:13px/1.6 ui-monospace,monospace;white-space:pre-line}
#count{font-weight:600;margin:10px 0 18px}footer{margin:24px 0}#ledger{max-height:62vh;overflow:auto;padding-right:9px}
@media(max-width:720px){main,header>div{padding:26px 14px}.grid{grid-template-columns:1fr}.number{grid-template-columns:1fr 1fr}article,section{padding:16px}select,input{width:100%}td{font-size:14px}summary strong{float:none;display:block;margin:0}}
</style>
<header><div><small>SBOMGuard &nbsp; / &nbsp; Research 11 &nbsp; · &nbsp; Frozen RC4</small>
<h1>Do the findings generalize?</h1>
<p>Across 50 fresh inventories and 700 real merger outputs, RC4 traced @HITS@ of 31,760 changed root-to-package relationships. One container pair accounts for every missed change.</p>
<div class="number"><div><b>100%</b><span>Observed path precision</span></div><div><b>99.57%</b><span>Path recall</span></div><div><b>192 / 196</b><span>Affected outputs flagged</span></div><div><b>0 / 440</b><span>False path alerts</span></div></div>
</div></header><main><div class="grid"><article><h3>Real mergers · 636 scorable outputs</h3><h2>Recall by source root</h2>
<table><thead><tr><th>Source</th><th>Found / expected</th><th>Recall</th></tr></thead><tbody>@SOURCES@</tbody></table>
<p>All changed paths came from same-ecosystem pairs. The 350 mixed outputs test false alarms only. Another 64 outputs had ambiguous references. RC4 flagged all 1,010 duplicate ID groups in those files.</p></article>
<article><h3>Separate experiment · 245 controls</h3><h2>What breaks detection?</h2>
<table><thead><tr><th>Intervention</th><th>Found / expected</th><th>Recall</th></tr></thead><tbody>@INTERVENTIONS@</tbody></table>
<p>On 45 matched pairs, adding a version to the output root reduced detection from 261 of 268 gains to zero. All 50 removed packages triggered a missing-component finding. None of the 50 clean controls triggered a path alert.</p></article></div>
<section class="warning"><h2>How to read the score</h2>
<p>All 136 misses involved HTTPD and Memcached. RC4 reported other inconsistencies in all four affected files. It found 31,624 of 31,704 gains and zero of 56 losses. The earlier Phase 10 replay covered known examples. This holdout uses fresh projects with the same inventory generator and merger versions.</p>
<p>Default policy blocked 78 real outputs. Strict policy blocked 692, including 432 of 440 path negatives. It also blocked 49 of 50 clean controls in the separate study. Review can reflect unresolved identity. A policy block alone does not establish a changed path.</p></section>
<section><h3>Evidence explorer</h3><h2>Inspect the 945 cases</h2>
<div id="filters"><select id="group" aria-label="Dataset"><option value="real">Real mergers</option><option value="control">Controls</option><option value="">All cases</option></select>
<select id="mode" aria-label="Tool or control"><option value="">All modes</option></select>
<select id="type" aria-label="Result"><option value="">All outcomes</option><option value="miss">Missed paths</option><option value="hit">Detected change</option><option value="neg">Path negatives</option><option value="broken">Broken references</option></select>
<input type="search" id="query" placeholder="Filter by project" aria-label="Filter by project"></div>
<p id="count" aria-live="polite"></p><div id="ledger"></div></section>
<footer>Phase 11 · CycloneDX 1.6 · RC4 · 50 pairs, two orders, seven modes. Repeated runs share inputs. A path is a declared dependency relationship. The study does not measure runtime impact or merger intent.</footer></main>
<script>
const data=@DATA@;
const $=k=>document.getElementById(k);
function list(){
 const modes=[...new Set(data.filter(r=>!$('group').value||r.real===($('group').value==='real')).map(r=>r.mode))].sort();
 $('mode').length=1;for(const m of modes)$('mode').add(new Option(m,m));show()
}
function show(){
 let n=0,found=0,missed=0,extras=0,held=0;
 const fragment=document.createDocumentFragment();
 for(const r of data){
  if(($('group').value&&r.real!==($('group').value==='real'))||($('mode').value&&r.mode!==$('mode').value)||!r.file.includes($('query').value.trim().toLowerCase()))continue;
  const broken=r.scope!=='scored',kind=$('type').value;
  if(kind&&!({miss:r.fn,hit:r.tp,neg:!broken&&!r.actual,broken})[kind])continue;
  n++;found+=r.tp||0;missed+=r.fn||0;extras+=r.fp||0;held+=broken;
  const el=document.createElement('details'),s=document.createElement('summary'),t=document.createElement('strong'),p=document.createElement('p');
  if(r.fn)el.className='miss';
  t.textContent=broken?'Unscored':r.actual?r.tp+' of '+(r.tp+r.fn)+' detected':'No expected change';
  s.append(t,r.left+' + '+r.right+' · '+r.mode);
  const lines=[r.file,r.verdict+' · default exit '+r.default+' · strict exit '+r.strict,
   'Findings  '+(Object.entries(r.codes).map(([k,v])=>k+' × '+v).join('   ')||'none'),
   broken?r.duplicates+' duplicate ID groups':r.tp+' true positives, '+r.fp+' false positives, '+r.fn+' false negatives'];
  if(!r.real)lines.push(r.assignments+' assignments checked, '+r.wrong.length+' wrong');
  for(const ex of r.missed_examples||[])lines.push('Missed  '+ex.join('  '));
  p.textContent=lines.join('\\n');el.append(s,p);fragment.append(el)
 }
 $('ledger').replaceChildren(fragment);$('ledger').scrollTop=0;
 $('count').textContent=n+' cases · '+held+' unscored · '+found+' paths found · '+missed+' missed · '+extras+' false';
}
$('group').onchange=list;$('mode').onchange=$('type').onchange=$('query').oninput=show;list();
</script></html>"""


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("output", type=Path)
    ap.parse_args().output.write_bytes(render().encode())
