"""Check RC7 against the same labels as RC6. No labels are derived from RC7."""
import argparse
import gzip
import json
from pathlib import Path

from phase09_audit import Inventory, ROLES, package
from phase09_run import HERE, require, sha, write
from phase11_labels import read
from phase11_run import case_path
from phase11_score import CODES, pointer, score
from phase13_run import locked
from phase13_score import projection, rollup as prior_rollup


def declarations(inputs, merged, row, relaxed):
    # Independent raw declaration comparison. No verifier mappings or package aliases.
    a, b = [projection(x[1]) for x in inputs]
    nodes, links = a[0] + b[0], a[1] + b[1]
    require(all(x == 1 for x in nodes.values()), "Repeated key")
    wrapper = merged["metadata"]["component"]
    removed = 0
    if wrapper["bom-ref"] not in row["roots"]:
        wid = wrapper["bom-ref"]
        require(wrapper["type"] == "application" and wrapper.get("version")
                and wrapper["name"] not in {k[2] for k in nodes}
                and not any(wrapper.get(k) for k in ["purl", "group", "hashes", "cpe"]), "Wrapper identity")
        roots = set(row["roots"])
        children = [x["bom-ref"] for x in wrapper.get("components", [])]
        rows = [r for r in merged["dependencies"] if r["ref"] == wid]
        require((not children or sorted(children) == sorted(roots)) and (rows or children), "Containment")
        if rows:
            require(len(rows) == 1 and "provides" not in rows[0] and
                    sorted(rows[0]["dependsOn"]) == sorted(roots), "Wrapper targets")
        merged["dependencies"] = [r for r in merged["dependencies"] if r["ref"] != wid]
        pending = [*wrapper.get("components", []), *merged.get("components", [])]
        flat = []
        for n in pending:
            flat.append({k: v for k, v in n.items() if k != "components"})
            for child in n.get("components", []):
                i = row["roots"].index(n["bom-ref"])
                require(not child.get("components") and child["bom-ref"] not in roots, "Depth")
                key = projection(dict(components=[child], dependencies=[]))[0]
                require(key <= (a, b)[i][0], "Wrong parent")
                flat.append(child)
        merged = dict(components=flat, dependencies=merged["dependencies"])
        if relaxed:
            # Reinsert only provably empty original declarations for comparison.
            by_id = {r["ref"]: r for r in merged["dependencies"]}
            for n in flat:
                key = next(iter(projection(dict(components=[n], dependencies=[]))[0]))
                if not (links[key, "dependsOn", frozenset()] and links[key, "provides", None]):
                    continue
                r = by_id.get(n["bom-ref"])
                if r is None:
                    merged["dependencies"].append(dict(ref=n["bom-ref"], dependsOn=[]))
                    removed += 1
                elif "dependsOn" not in r and "provides" not in r:
                    r["dependsOn"] = []
                    removed += 1
    require((nodes, links) == projection(merged), "Raw declaration drift " + row["file"])
    require(not relaxed or removed, "No omitted leaves")
    return removed


def events(report):
    return {(f["module"], f["code"], package(f["details"]["to"].get("purl")))
            for f in report["findings"] if f["code"] in CODES}


def audit(row, src, path, record, r, prior, purls):
    old, new = record["prior_body"], record["report"]
    name = row["file"]
    require(record["prior_graph"] == prior["graph"] and old["verdict"] == prior["verdict"], name)
    require(record["same_mappings"] and old["mappings"] == new["mappings"], "Mapping drift " + name)
    require(r["assembly"] <= r["graph"] <= r["strict"] and r["graph"] <= prior["graph"], name)
    require(r["strict"] == prior["strict"], "Strict decision drift")
    if r["assembly"] < r["strict"]:
        require(r["verdict"] == "Review" and set(r["codes"]) == {"SG007"} and
                row["scope"] == "scored" and not r["actual"] and not new["coordinate_changes"], name)
        r["omitted_leaves"] = declarations(src, read(path), row, r["assembly"] < r["graph"])
    if row["scope"] != "scored":
        require(r["assembly"] == 1, name)
        return
    expected = {(role, code, purls[k]) for role, code, k in row["truth"]}
    before, after = events(old), events(new)
    require(before <= after <= expected and len(before) == prior["tp"] and len(after) == r["tp"], name)
    require(not any(r.get(k) for k in ["wrong", "invalid", "unsupported", "fp", "missing_extra"]), name)
    r.update(added=len(after-before), root_checks=0, wrong_roots=0, isolated=0)
    doc = read(path)
    for m in new["modules"]:
        i = ROLES.index(m["document"])
        p = m.get("provenance")
        for anchor in [m["merged_root"], p and p["merged_anchor"]]:
            if anchor:
                r["root_checks"] += 1
                r["wrong_roots"] += not (anchor["document"] == "merged" and
                    pointer(doc, anchor["pointer"])["bom-ref"] == anchor["bom_ref"] == row["roots"][i])
        if p:
            r["wrong_roots"] += pointer(doc, p["boundary"])["bom-ref"] != row["roots"][1-i]
            if p.get("isolated_inventory"):
                require(not src[i][0].root.get("version") and src[i][0].root["type"] == "file"
                        and p["isolated_inventory"] == len(src[i][0].nodes)-1, name)
                r["isolated"] += 1
    require(not r["wrong_roots"], name)


def rollup(rows):
    d = prior_rollup(rows)
    d["assembly"] = prior_rollup([{**r, "graph": r["assembly"]} for r in rows])["graph"]
    for field in ["prior_graph", "prior_tp", "added", "isolated", "omitted_leaves"]:
        d[field] = sum(r.get(field, 0) for r in rows)
    return d


def evaluate(root, reports):
    c, labels = locked(root)
    index = read(reports / "index.json")
    require(index["labels"] == sha(root/"labels.json") and index["binaries"] == [
        read(HERE/f"phase{n}-candidate.json")["binary"] for n in [13, 14]], "Different run")
    sources = {}
    for item in c["inputs"]:
        path = root/"cache"/(item["id"]+".json")
        sources[item["id"]] = Inventory(path), read(path)
    previous = {r["file"]: r for r in read(HERE/"phase13-cases.json")}
    rows = []
    for row in labels["cases"]:
        name = row["file"]
        prior = previous[name]
        path = case_path(root, row)
        src = [sources[row[k]] for k in ["left", "right"]]
        raw = reports/(name+".gz")
        require(sha(path) == row["sha256"] and sha(raw) == index["reports"][name], name)
        record = json.loads(gzip.decompress(raw.read_bytes()))
        r = score(row, record, src, path, labels["purls"])
        r.update({k: record[k] for k in ["graph", "assembly", "reason", "assembly_reason", "prior_graph"]})
        r.update({k: prior[k] for k in ["generators", "ecosystems", "root_status"]})
        r.update(prior_tp=prior.get("tp", 0), prior_default=prior["default"])
        audit(row, src, path, record, r, prior, labels["purls"])
        rows.append(r)
        if len(rows) % 100 == 0:
            print("Checked", len(rows), flush=True)
    require(len(rows) == len(index["reports"]) == len(previous) == 945, "Case count")
    result = dict(binaries=index["binaries"], labels=index["labels"], invocations=5*len(rows),
                  skipped=labels["skipped"], same_mappings=len(rows))
    for real, key in [(True, "real"), (False, "controls")]:
        group = [r for r in rows if r["real"] == real]
        result[key] = rollup(group)
        for field in ["mode", "generators", "ecosystems", "root_status"]:
            result[key]["by_"+field] = {k: rollup([r for r in group if r[field] == k])
                                        for k in sorted({r[field] for r in group})}
    return result, rows


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("workspace", type=Path)
    ap.add_argument("reports", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    result, rows = evaluate(args.workspace, args.reports)
    for name, data in [("results", result), ("cases", rows)]:
        p = HERE/("phase14-"+name+".json")
        if args.check:
            require(read(p) == data, "Recount mismatch " + name)
        else:
            write(p, data)
    for key in ["real", "controls"]:
        d = result[key]
        print(key, d["events"], d["outputs"], d["graph"], d["assembly"])
