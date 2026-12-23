"""Audit RC7 path witnesses, root evidence and each selected occurrence."""
import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import gzip
import json
from pathlib import Path
from statistics import median
from math import ceil

from phase09_run import HERE, require, sha, write
from phase09_audit import Inventory, ROLES
from phase11_labels import read
from phase11_score import score, pointer, summary
from phase15_run import locked


def audit(batch):
    root, reports, table, urls, rows, hashes = batch
    src = []
    keys = [rows[0][k] for k in ("left","right")]
    for k in keys:
        path = root/"cache"/(k+".json")
        src.append((Inventory(path),read(path)))
    for row in rows:
        name = row["file"]
        merged = root/"controls"/name
        path = reports/(name+".gz")
        require(sha(merged)==row["sha256"] and sha(path)==hashes[name], name)
        record = json.loads(gzip.decompress(path.read_bytes()))
        if record.get("errors"):
            yield dict(file=name, pair=row["pair"], mode=row["mode"], scope="error",
                       elapsed_ms=record["elapsed_ms"], errors=[e["code"] for e in record["errors"]],
                       missed=len(row["truth"]))
            continue
        r = score(row,record,src,merged,urls)
        r.update(pair=row["pair"],graph=record["graph"],assembly=record["assembly"],
                 elapsed_ms=record["elapsed_ms"],enriched=row.get("enriched",False),
                 generators=" + ".join(sorted(table[k]["generator"] for k in keys)),
                 ecosystems=" + ".join(sorted(table[k]["ecosystem"] for k in keys)),
                 isolated=not table[keys[1]]["reachable"], root_checks=0, wrong_roots=0,
                 disputed_commits=0, disputed_wrong=0)
        doc = read(merged)
        for m in record["report"]["modules"]:
            i = ROLES.index(m["document"])
            p = m.get("provenance")
            if p:
                r["root_checks"] += 1
                r["wrong_roots"] += pointer(doc,p["boundary"])["bom-ref"] != row["roots"][1-i]
            for ref, which in [(m["merged_root"],i), (p and p["merged_anchor"],i)]:
                if ref:
                    r["root_checks"] += 1
                    r["wrong_roots"] += not (ref["document"] == "merged" and
                        pointer(doc, ref["pointer"])["bom-ref"] == ref["bom_ref"] == row["roots"][which])
        if row["mode"] == "duplicate":
            for m in record["report"]["mappings"]:
                for s in m["sources"]:
                    if s["document"] != "source_a" or not s["pointer"].startswith("/components/"):
                        continue
                    if "sg11-a-"+str(1+int(s["pointer"].split("/")[-1])) != row["competing"]:
                        continue
                    hit = m["candidates"][0] if m["status"] == "exact" else m["selected"]
                    if hit:
                        r["disputed_commits"] += 1
                        r["disputed_wrong"] += hit["bom_ref"] != row["competing"]
        yield r


def group(batch):
    return list(audit(batch))


def totals(rows):
    errors = [r for r in rows if r["scope"]=="error"]
    scored = [r for r in rows if r["scope"]=="scored"]
    d = summary(scored)
    d.update(attempted=len(rows), errors=len(errors), withheld_events=sum(r["missed"] for r in errors))
    for k in ("graph","assembly"):
        d[k] = {label:sum(r[k] for r in scored if r["actual"]==flag)
                for label,flag in [("positive",True),("negative",False)]}
    for k in ("root_checks","wrong_roots","disputed_commits","disputed_wrong"):
        d[k] = sum(r[k] for r in scored)
    d["fully_detected"] = sum(bool(r["tp"]) and not r["fn"] for r in scored)
    d["any_hit"] = sum(bool(r["tp"]) for r in scored)
    d["pairs_with_misses"] = len({r["pair"] for r in scored if r["fn"]})
    return d


def aggregate(rows):
    result = dict(overall=totals(rows))
    for field in ("mode","generators","ecosystems","isolated","enriched"):
        result[field] = {str(k):totals([r for r in rows if r.get(field)==k])
                         for k in sorted({r[field] for r in rows if field in r})}
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for p in ("root", "reports"):
        ap.add_argument(p, type=Path)
    ap.add_argument("--jobs",type=int,default=5)
    ap.add_argument("--check",action="store_true")
    args = ap.parse_args()
    root,reports = args.root.resolve(),args.reports.resolve()
    c,labels,binary = locked(root)
    index = read(reports/"index.json")
    require(index["binary"] == binary and index["labels"] == sha(root/"labels.json"),"Drift")
    table = {r["id"]:r for r in c["inputs"]}
    cases = labels["cases"]
    require(len(cases)==len(index["reports"])==2600,"Missing inputs")
    batches = []
    for i in range(0,len(cases),13):
        part = cases[i:i+13]
        pair = {k:table[k] for k in [part[0]["left"],part[0]["right"]]}
        hashes = {r["file"]:index["reports"][r["file"]] for r in part}
        batches.append((root,reports,pair,labels["purls"],part,hashes))
    rows = []
    with ProcessPoolExecutor(args.jobs) as pool:
        for batch in pool.map(group,batches):
            rows.extend(batch)
            if len(rows)%260==0:
                print("Checked",len(rows),flush=True)
    elapsed = sorted(ms for r in rows for ms in r.pop("elapsed_ms"))
    performance = dict(workers=index["jobs"],invocations=len(elapsed),wall_seconds=index["elapsed_seconds"],
                       median_ms=round(median(elapsed),3),p95_ms=elapsed[ceil(.95*len(elapsed))-1])
    result = aggregate(rows)
    for key,data in [("cases",rows),("results",result),("performance",performance)]:
        dest = HERE/f"phase15-{key}.json"
        if not args.check:
            write(dest,data)
        elif key!="performance":
            require(read(dest)==data,"Recount drift "+key)
    print(result["overall"])
    print(performance)


if __name__ == "__main__":
    main()
