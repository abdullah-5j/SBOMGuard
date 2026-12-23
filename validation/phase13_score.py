"""Audit held-out relationship findings, placements and CI policy decisions."""
import argparse
from collections import Counter
import gzip
import json
from pathlib import Path

from phase09_audit import Inventory, ROLES, package
from phase09_run import HERE, require, sha, write
from phase11_labels import read
from phase11_run import case_path
from phase11_score import pointer, score, summary
from phase13_run import locked


def projection(doc):
    # Reconstruct the declared graph without using verifier mappings.
    nodes = [doc.get("metadata", {}).get("component"), *doc.get("components", [])]
    keys = {}
    for n in filter(None, nodes):
        k = (n["type"], n.get("group"), n["name"], n.get("version"),
             n.get("purl"), n.get("cpe"), tuple(sorted(
                 (h["alg"], h["content"].lower()) for h in n.get("hashes", []))))
        require(n.get("bom-ref") and not n.get("components") and n["bom-ref"] not in keys, "Definition")
        keys[n["bom-ref"]] = k
    links = Counter()
    for row in doc["dependencies"]:
        for name in ("dependsOn", "provides"):
            targets = frozenset(keys[v] for v in row[name]) if name in row else None
            links[keys[row["ref"]], name, targets] += 1
    return Counter(keys.values()), links


def confirm(row, inputs, path, record, r):
    rep = record["report"]
    if record["strict"] == 1 and record["graph"] == 0:
        require(r["verdict"] == "Review" and set(r["codes"]) == {"SG007"} and
                r["scope"] == "scored" and not r["actual"] and not rep["coordinate_changes"],
                "Unsafe exception " + r["file"])
        a, b, merged = [projection(doc) for doc in [inputs[0][1], inputs[1][1], read(path)]]
        require(a[0]+b[0] == merged[0] and a[1]+b[1] == merged[1] and
                all(n == 1 for n in merged[0].values()), "Declaration drift " + r["file"])
    if row["scope"] != "scored":
        return
    docs = read(path)
    r["root_checks"], r["wrong_roots"] = 0, 0
    for m in rep.get("modules", []):
        i = ROLES.index(m["document"])
        p = m.get("provenance")
        for anchor in (m["merged_root"], p and p["merged_anchor"]):
            if anchor:
                r["root_checks"] += 1
                r["wrong_roots"] += not (anchor["document"] == "merged" and
                    pointer(docs, anchor["pointer"])["bom-ref"] == anchor["bom_ref"] == row["roots"][i])
        if p:
            r["wrong_roots"] += pointer(docs,p["boundary"])["bom-ref"] != row["roots"][1-i]


def rollup(rows):
    result = summary(rows)
    result["graph"] = dict(all=sum(r["graph"] == 1 for r in rows),
                  positive=sum(r["graph"] == 1 and r.get("actual") is True for r in rows),
                  negative=sum(r["graph"] == 1 and r.get("actual") is False for r in rows),
                  errors=sum(r["graph"] not in (0,1) for r in rows))
    result["relief"] = sum(r["strict"] == 1 and r["graph"] == 0 for r in rows)
    result["root_checks"] = sum(r.get("root_checks",0) for r in rows)
    result["wrong_roots"] = sum(r.get("wrong_roots",0) for r in rows)
    result["pairs"] = len({tuple(sorted([r["left"], r["right"]])) for r in rows})
    return result


def totals(rows):
    def groups(field, group):
        return {k:rollup([r for r in group if r[field] == k]) for k in sorted({r[field] for r in group})}
    result = {}
    for real, key in [(True,"real"), (False,"controls")]:
        group = [r for r in rows if r["real"] == real]
        result[key] = dict(**rollup(group), by_mode=groups("mode",group),
                           ecosystems=groups("ecosystems",group), generators=groups("generators",group),
                           root_status=groups("root_status",group))
    return result


def evaluate(root, reports):
    c, labels = locked(root)
    index = read(reports / "index.json")
    require(index["labels"] == sha(root/"labels.json") and index["binaries"] == [
        read(HERE/("phase13-"+name+".json"))["binary"] for name in ("freeze","candidate")], "Different run")
    table = {r["id"]: r for r in c["inputs"]}
    sources = {}
    for key in table:
        path = root/"cache"/(key+".json")
        sources[key] = Inventory(path), read(path)
    rows = []
    for row in labels["cases"]:
        name = row["file"]
        path = case_path(root,row)
        ids = row["left"],row["right"]
        src = [sources[k] for k in ids]
        if row["scope"] == "merger_error":
            record = dict(default=None,strict=None,graph=None,report=dict(verdict="MergerError"))
        else:
            raw = reports/(name+".gz")
            require(sha(path) == row["sha256"] and sha(raw) == index["reports"][name],name)
            record = json.loads(gzip.decompress(raw.read_bytes()))
        r = score(row, record, src, path, labels["purls"])
        r["graph"] = record["graph"]
        r["reason"] = record.get("reason","")
        for field in ("generator","ecosystem"):
            r[field+"s"] = " + ".join(sorted(table[k][field] for k in ids))
        r["root_status"] = "both_reachable" if all(table[k]["reachable"] for k in ids) else "one_isolated"
        confirm(row,src,path,record,r)
        rows.append(r)
    require(len(index["reports"]) == sum(r["scope"]!="merger_error" for r in rows), "Case count")
    result = dict(binaries=index["binaries"],labels=index["labels"],invocations=5*len(index["reports"]),
                  skipped=labels["skipped"], **totals(rows))
    return result, rows


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("workspace", type=Path)
    ap.add_argument("reports", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    result, rows = evaluate(args.workspace,args.reports)
    for name, data in [("results",result), ("cases",rows)]:
        p = HERE/("phase13-"+name+".json")
        if args.check:
            require(read(p) == data, "Recount mismatch " + name)
        else:
            write(p, data)
    for k, part in [("real",result["real"]), *result["controls"]["by_mode"].items()]:
        print(k,part["n"],part["scored"],part["events"],part["strict"]["all"],part["graph"]["all"],part["wrong"])
