"""Render the paired results as an offline, printable HTML page."""
from html import escape
import json
from pathlib import Path
import sys

phase = "07" if "--phase07" in sys.argv[2:] else "06"
prior = "06" if phase == "07" else "05"
data = json.loads(Path(__file__).with_name(f"phase{phase}-comparison.json").read_bytes())
rows = data["trials"]
changed = [r for r in rows if r["case"] != "clean"]
n = len(changed)
before, after = [sum(r[s]["exact"] for r in changed) for s in ("baseline", "candidate")]
added = sum(r["candidate"]["exact"] and not r["baseline"]["exact"] for r in changed)
lost = sum(r["baseline"]["exact"] and not r["candidate"]["exact"] for r in changed)
clean = data["summary"]["candidate"]["clean"]
html = ["""<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width, initial-scale=1">
<title>SBOMGuard | Paired replay</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f5f6f3;color:#152e36;font:16px/1.55 system-ui,sans-serif}
main{max-width:1020px;margin:auto;padding:30px 4%}header{background:#12313b;color:white;padding:28px;border-radius:16px}
small,h3{font:bold 12px/1.5 Consolas,monospace;text-transform:uppercase;letter-spacing:1.6px}
header small{color:#70ddbf}h1{font-size:clamp(27px,4vw,42px);line-height:1.12;letter-spacing:-1.3px;margin:14px 0}
header p{margin:0;color:#d7e4e9}h2{font-size:22px;margin:27px 0 10px}h3{margin:0;color:#41626a}
section{background:white;border:1px solid #dce2e5;border-radius:14px;padding:18px;margin:12px 0}
.bar{display:flex;gap:12px;align-items:center;margin-top:12px}b{font-variant-numeric:tabular-nums}
.track{flex:1;height:16px;background:#edf0ec;border-radius:4px;overflow:hidden}.track div{height:100%;background:#23876f}
.old .track div{background:#8099a4}.key{display:flex;gap:8px;flex-wrap:wrap}
span{padding:3px 7px;border-radius:4px;display:inline-block;font-weight:600;font-size:13px}
.exact{background:#d8f2e8;color:#075744}.review{background:#fff0d3;color:#805500}.signal{background:#e4e4ff;color:#393896}
table{border-collapse:collapse;width:100%;text-align:left;font-size:14px}td,th{padding:8px 5px;border-bottom:1px solid #e1e8eb}
.table{overflow:auto}details td{overflow-wrap:anywhere}details table{table-layout:fixed}summary{cursor:pointer;font-weight:650}footer{font-size:13px;color:#49646c}
@media(max-width:600px){section{padding:10px}td,th,span{font-size:12px}header{padding:20px}}
</style></head><body><main>"""]
html.append(f"""<header><small>SBOMGuard / Phase {phase} · Windows x64</small>
<h1>{after} of {n} changes identified</h1>
<p>Exact detection rose from {100*before/n:.1f}% to {100*after/n:.1f}% across paired trials.
The new verifier gained {added} exact findings and lost {lost}.</p></header>
<h2>Which changes became visible?</h2>""")
for case, label in [("lost", "Deleted dependencies"), ("redirect", "Redirected dependencies"),
                    ("dangling", "Dangling references")]:
    subset = [r for r in changed if r["case"] == case]
    html.append(f"<section><h3>{label} · {subset[0]['expected']}</h3>")
    for k, version, cls in [("baseline", f"Phase {prior}", "old"), ("candidate", f"Phase {phase}", "new")]:
        hits = sum(r[k]["exact"] for r in subset)
        html.append(f'<div class="bar {cls}">{version}<div class=track><div style="width:{100*hits/len(subset)}%"></div></div><b>{hits} / {len(subset)}</b></div>')
    html.append("</section>")
html.append("""<h2>Evidence by input</h2><p>Each cell shows the old result followed by the new one.
An exact result requires the correct finding code and the changed reference. An addition alone cannot establish a redirect.</p>
<div class=key><span class=exact>Exact</span><span class=signal>Added link only</span><span class=review>Review</span></div>
<section class=table><table><thead><tr><th>Input</th><th>Deleted</th><th>Redirected</th><th>Dangling</th></tr></thead><tbody>""")


def outcome(trial):
    if trial["exact"]:
        return "<span class=exact>Exact</span>"
    if "SG006" in trial["codes"]:
        return "<span class=signal>Added link only</span>"
    return "<span class=review>Review</span>"


for name in dict.fromkeys(r["input"] for r in changed):
    html.append(f"<tr><th>{escape(name)}</th>")
    for case in ("lost", "redirect", "dangling"):
        row = next(r for r in changed if r["input"] == name and r["case"] == case)
        html.append("<td>" + outcome(row["baseline"]) + " → " + outcome(row["candidate"]) + "</td>")
    html.append("</tr>")
if phase == "07":
    audit = json.loads(Path(__file__).with_name("phase07-identity.json").read_bytes())
    tests = audit["challenges"]
    positive = sum(t["selected"] is not None for t in tests)
    old = data["summary"]["baseline"]["clean"]
    archive = audit["archive_cross_check"]
    html.append(f"""</tbody></table></section>
<h2>Did the new matches hold up?</h2>
<section><h3>Clean controls · 14 merges</h3>
<p>Pass rose from {old['Pass']} to {clean['Pass']}. Review fell from {old['Review']} to {clean['Review']}.
Neither version reported an inconsistency on a clean merge.</p>
<h3>Known placements · no supplied mappings</h3>
<p>All {len(audit['paired_matches'])} new assignments matched their known positions. They represent one
npm-integrity root across four runs. Its metadata role and normalized package URL survived the merge,
so the verifier could check its deleted and redirected dependencies.</p>
<details><summary>Separate identity tests · {positive} correct selections and {len(tests)-positive} safe refusals</summary>
<table><thead><tr><th>Scenario</th><th>Expected</th><th>Result</th></tr></thead><tbody>""")
    for t in tests:
        html.append(f"<tr><td>{escape(t['case'])}</td><td>{escape(t['expected'] or 'No selection')}</td>"
                    f"<td>{escape(t['selected'] or t['status'])}</td></tr>")
    html.append(f"""</tbody></table></details></section>
<h2>Why two changes remain unresolved</h2>
<section><p>The npm-local target has no version, matching digest or independent parent. Its only incoming
edge is the one under test. Trusting that edge to choose the target could hide a redirect.</p>
<p>The deletion stayed in review. The redirect triggered an added-link finding alone, bringing the total
to {data['summary']['candidate']['any_hard_finding']} hard findings in {n} changed cases.
Supplying the known target separately identified both changes. Neither assisted result counts above.</p></section>
<h2>Archived merger outputs</h2><section><p>All {archive['unchanged_verdicts']} verdicts held.
Across six outputs, {archive['distinct_signatures']} distinct component records had matching names, types,
versions, package URLs, local references and digest sets. These repeated observations lack independent
build provenance. They cannot establish a general false-match rate.</p></section>
<footer>SBOMGuard · 0.1.0-rc.2 → 0.1.0-rc.3 · 12 inputs with changes · 14 clean controls</footer></main></body></html>""")
else:
    html.append(f"""</tbody></table></section>
<h2>Clean controls</h2><p>Both versions returned {clean['Pass']} Pass, {clean['Review']} Review and
{clean.get('Inconsistent',0)} Inconsistent on the same {sum(clean.values())} clean merges.</p>
<section><details><summary>How to interpret the remaining cases</summary>
<p>Unversioned components in two npm examples touch the changed edge. Three cases stop at identity review.
In the fourth, the new edge is visible but the original target remains uncertain.</p>
<p>The six gains come from three related cdxgen releases. The study measures a known limitation on selected documents.
Its percentages cannot predict performance on arbitrary projects.</p></details></section>
<footer>SBOMGuard · 0.1.0-rc.1 → 0.1.0-rc.2 · 12 inputs with changes · 14 clean controls</footer></main></body></html>""")
Path(sys.argv[1]).write_text("".join(html), encoding="utf8")
