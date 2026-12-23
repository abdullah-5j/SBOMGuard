"""Validate paired RC5 results using the unmodified Phase 11 event scorer and label lock."""
import argparse
from collections import Counter
from pathlib import Path

from phase09_audit import Inventory, ROLES, package
from phase09_run import HERE, require, sha, write
from phase11_labels import read
from phase11_run import case_path
from phase11_score import aggregate, pointer, score
from phase12_run import inputs, unpack


def claims(rep):
    return {(f["module"], f["code"], package(f["details"]["to"].get("purl")))
            for f in rep["findings"] if f["code"] in ("SG008", "SG009")}


def check_anchors(row, src, output, rep, stats):
    if row["scope"] != "scored":
        require(not claims(rep) and not any(m.get("provenance") for m in rep["modules"]),
                "Path on unscorable graph")
        return
    doc = read(output)
    roots = row["roots"]
    for m in rep["modules"]:
        i = ROLES.index(m["document"])
        p = m.get("provenance")
        for candidate in [m["merged_root"], p and p["merged_anchor"]]:
            if candidate:
                stats["roots_checked"] += 1
                require(candidate["document"] == "merged" and
                        pointer(doc, candidate["pointer"])["bom-ref"] == candidate["bom_ref"] == roots[i],
                        "Wrong root " + row["file"])
        if not p:
            continue
        stats["boundaries_checked"] += 1
        require(pointer(doc, p["boundary"])["bom-ref"] == roots[1-i], "Wrong boundary")
        url = p.get("version_support")
        if url:
            stats["enriched_roots"] += 1
            g = Inventory(output)
            before, peer = src[i][0], src[1-i][0]
            require(url not in peer.purls and url in before.paths(before.root["bom-ref"], set()) and
                    url in g.paths(roots[i], {roots[1-i]}) and
                    list(before.labels.values()).count(url) == list(g.labels.values()).count(url) == 1,
                    "Uncorroborated enrichment")


def evaluate(root, reports):
    c, labels = inputs(root)
    index = read(reports / "index.json")
    freeze = read(HERE / "phase12-freeze.json")
    require(index["rc4"] == read(HERE / "phase11-freeze.json")["binary"]
            and index["rc5"] == freeze["binary"] and index["labels"] == sha(root / "labels.json")
            and len(index["reports"]) == 945, "Unexpected run")
    src = {}
    for item in c["inputs"]:
        path = root / "cache" / (item["id"] + ".json")
        src[item["id"]] = Inventory(path), read(path)
    baseline = read(HERE / "phase11-cases.json")
    archive = read(root / "reports/index.json")
    stats, rows = Counter(), []
    for row, prior in zip(labels["cases"], baseline, strict=True):
        name = row["file"]
        raw = case_path(root, row)
        previous, candidate = [folder / (name + ".gz") for folder in (root / "reports", reports)]
        require(name == prior["file"] and sha(raw) == row["sha256"] and sha(previous) == archive[name]
                and sha(candidate) == index["reports"][name], name)
        old, new = unpack(previous), unpack(candidate)
        a, b = old["report"], new["report"]
        sources = [src[row[k]] for k in ("left", "right")]
        r = score(row, new, sources, raw, labels["purls"])
        check_anchors(row, sources, raw, b, stats)
        stats["mapping_changes"] += a["mappings"] != b["mappings"]
        stats["policy_changes"] += any(old[k] != new[k] for k in ("default", "strict"))
        stats["coverage_changes"] += a["coverage"] != b["coverage"]
        stats["verdict_changes"] += a["verdict"] != b["verdict"]
        stats["direct_changes"] += a["relationships"] != b["relationships"]
        stats["coordinate_report_changes"] += a["coordinate_changes"] != b["coordinate_changes"]
        if row["scope"] == "scored":
            want = {(role, code, labels["purls"][j]) for role, code, j in row["truth"]}
            old_hits, new_hits = claims(a) & want, claims(b) & want
            require(len(old_hits) == prior["tp"] and len(new_hits) == r["tp"], "Claim count " + name)
            r["recovered"] = len(new_hits - old_hits)
            r["regressed"] = len(old_hits - new_hits)
            stats["recovered"] += r["recovered"]
            stats["regressed"] += r["regressed"]
            stats["improved_cases"] += r["tp"] > prior["tp"]
        rows.append(r)
    return dict(rc4=index["rc4"], rc5=index["rc5"], labels=index["labels"], checks=dict(stats),
                **aggregate(rows, c)), rows


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("workspace", type=Path)
    ap.add_argument("reports", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    result, rows = evaluate(args.workspace, args.reports)
    for name, data in [("results", result), ("cases", rows)]:
        path = HERE / ("phase12-" + name + ".json")
        if args.check:
            require(read(path) == data, "Recount changed " + name)
        else:
            write(path, data)
    print(result["checks"])
    for name, data in [("real", result["real"]), *result["interventions"].items()]:
        print(name, data["events"], data["outputs"], data["wrong"])
