"""Recount real losses and investigate the two groups of missed controls."""
import argparse
from collections import Counter
import gzip
import json
from pathlib import Path

from phase09_audit import Inventory, ROLES, package
from phase09_run import HERE, sha, write, require
from phase11_labels import read
from phase11_run import case_path
from phase13_run import locked


def audit(root, reports):
    c, labels = locked(root)
    sources = {x["id"]:Inventory(root/"cache"/(x["id"]+".json")) for x in c["inputs"]}
    counts = Counter()
    index = read(reports/"index.json")["reports"]
    pairs = set()
    for row, result in zip(labels["cases"],read(HERE/"phase13-cases.json"),strict=True):
        require(row["file"] == result["file"], "Misaligned reports")
        if not row.get("truth"):
            continue
        path = case_path(root,row)
        report = reports/(row["file"]+".gz")
        require(sha(path) == row["sha256"] and sha(report) == index[path.name], "Different case")
        rep = json.loads(gzip.decompress(report.read_bytes()))["report"]
        hits = {(d["module"],d["code"],package(d["details"]["to"]["purl"])) for d in rep["findings"]
                if d["code"] in ("SG008","SG009")}
        truth = {(role,code,labels["purls"][i]) for role,code,i in row["truth"]}
        require(len(hits & truth) == result["tp"] and len(truth-hits) == result["fn"], "Recount")
        if not result["real"] and truth == hits:
            continue
        out = Inventory(path)
        if result["real"]:
            pairs.add(tuple(sorted([row["left"],row["right"]])))
        for role,code,url in (truth if result["real"] else truth-hits):
            src = sources[row[("left","right")[ROLES.index(role)]]]
            if result["real"]:
                require(code == "SG009" and row["mode"].startswith("asm-"), "Unexpected real event")
                if url.startswith("pkg:npm/expect@"):
                    scoped = url.replace("pkg:npm/expect@", "pkg:npm/%40jest/expect@")
                    require(url in src.purls and url not in out.purls and scoped in src.purls & out.purls,
                            "Expected scoped and unscoped declarations")
                    counts["unscoped_expect_missing"] += 1
                else:
                    require(url.startswith("pkg:golang/") and url in out.purls, "Unexpected loss")
                    counts["go_retained_but_unreachable"] += 1
            elif not src.paths(src.root["bom-ref"], set()):
                m = next(m for m in rep["modules"] if m["document"] == role)
                require(row["mode"] == "enriched" and not m["provenance"] and not src.adj[src.root["bom-ref"]],
                        "Missing corroboration")
                counts["isolated_enrichment"] += 1
            else:
                require(url.startswith("pkg:rpm/") and "epoch=" in url, "Unexpected control miss")
                endpoint = next(n for n in out.nodes if package(n.get("purl")) == url)
                epoch, version = endpoint["version"].split(":", 1)
                require("epoch="+epoch in url and "@"+version+"?" in url, "Version fields")
                counts["rpm_epoch"] += 1
    counts["affected_pairs"] = len(pairs)
    return dict(counts)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("workspace", type=Path)
    ap.add_argument("reports", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    counts = audit(args.workspace, args.reports)
    path = HERE/"phase13-audit.json"
    if args.check:
        require(counts == read(path), "Different breakdown")
    else:
        write(path,counts)
    print(counts)
