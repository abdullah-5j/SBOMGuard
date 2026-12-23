"""Construct independent membership labels and known-placement controls before verification."""
import argparse
from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path

from mergers import MODES
from phase09_audit import Inventory, ROLES, package
from phase09_run import HERE, require, sha, write
from phase11_collect import prior, family, PLAN
from study import schema_checker


def read(path):
    return json.loads(path.read_bytes())


def cohort(root):
    c = read(root / "cohort.json")
    for k, file in [("protocol", "plan.md"), ("pool", "pool.json"), ("freeze", "freeze.json")]:
        require(sha(HERE / ("phase11-" + file)) == c[k], "Changed " + k)
    require(c["protocol"] == PLAN, "Protocol hash")
    names, hashes, artifacts = prior()
    fingerprints = {s.split("@")[-1] for s in artifacts if s}
    for r in c["inputs"]:
        key = family(r["source"])
        ids = {s.split("@")[-1] for s in r["fingerprints"]}
        require(key not in names and r["hash"] not in hashes and not ids & fingerprints, "Overlap")
        names.add(key)
        hashes.add(r["hash"])
        fingerprints.update(ids)
        require(sha(root / "cache" / (r["id"] + ".json")) == r["hash"], "Input hash")
    require(len(set(r["id"] for r in c["inputs"])) == 50, "Input IDs")
    require(Counter(x for pair in c["pairs"] for x in pair) ==
            Counter({r["id"]: 2 for r in c["inputs"]}), "Pair balance")
    return c


def closure(doc, g, start, blocked):
    # Second traversal uses raw rows, no adjacency list, queue or witness paths.
    seen = {start}
    while True:
        n = len(seen)
        for row in doc.get("dependencies", []):
            if row["ref"] in seen:
                seen.update(v for v in row.get("dependsOn", []) if v != blocked)
        if len(seen) == n:
            break
    labels = {g.labels[x] for x in seen - {start}} - {None}
    require(labels == set(g.paths(start, {blocked})), "Traversal disagreement")
    return labels


def source(path):
    g = Inventory(path)
    return g, closure(read(path), g, g.root["bom-ref"], None)


def truth(src, dst, doc, roots):
    events = []
    for i, (_, before) in enumerate(src):
        after = closure(doc, dst, roots[i], roots[1-i])
        for code, delta in (("SG008", after-before), ("SG009", before-after)):
            events.extend((ROLES[i], code, p) for p in sorted(delta))
    return events


def label(row, path, src, checker, known=None):
    require(sha(path) == row["sha256"], "Output hash")
    try:
        doc = read(path)
        row["valid"] = checker.is_valid(doc)
        dst = Inventory(path)
    except (KeyError, ValueError, TypeError) as e:
        return dict(row, scope="unreadable", reason=type(e).__name__)
    row.update(duplicates=len(dst.duplicates), dangling=len(dst.dangling))
    if dst.duplicates or dst.dangling:
        return dict(row, scope="broken_references")
    roots = known or [dst.locate(g.root) for g, _ in src]
    if None in roots or roots[0] == roots[1]:
        return dict(row, scope="root_unresolved")
    if known:
        require(row["valid"] and all(k in dst.ids for k in known), "Invalid control")
    return dict(row, scope="scored", roots=roots, truth=truth(src, dst, doc, roots))


def newref(i, j):
    return f"sg11-{'ab'[i]}-{j}"


def controls(root, a, b, src, checker, skipped):
    merged = dict(bomFormat="CycloneDX", specVersion="1.6", version=1, metadata={},
                  components=[], dependencies=[])
    roots = [newref(i, 0) for i in range(2)]
    refs = []
    for i, (g, _) in enumerate(src):
        names = {}
        for j, n in enumerate(g.nodes):
            node = deepcopy(n)
            node["bom-ref"] = names[n["bom-ref"]] = newref(i, j)
            if i == j == 0:
                merged["metadata"]["component"] = node
            else:
                merged["components"].append(node)
        refs.append(names)
        for row in read(root / "cache" / ([a, b][i] + ".json"))["dependencies"]:
            merged["dependencies"].append(dict(ref=names[row["ref"]],
                dependsOn=[names[x] for x in row.get("dependsOn", [])]))
    merged["components"].sort(key=lambda n: hashlib.sha256(n["bom-ref"].encode()).digest())

    def emit(mode, doc, **fields):
        path = root / "controls" / f"{a}_{b}_{mode}.json"
        write(path, doc)
        row = dict(left=a, right=b, mode=mode, file=path.name, sha256=sha(path), **fields)
        result = label(row, path, src, checker, roots)
        require(result["scope"] == "scored" and bool(result["truth"]) == (mode != "clean"),
                f"Unexpected intervention {path.name}")
        return result

    yield emit("clean", merged)
    g, reach = src[0]
    counts = Counter(g.labels.values())
    _, target, ref = min((p in src[1][0].purls, p, refs[0][k]) for k, p in g.labels.items()
                         if p in reach and counts[p] == 1)
    loss = deepcopy(merged)
    for row in loss["dependencies"]:
        row["dependsOn"] = [v for v in row["dependsOn"] if v != ref]
    yield emit("loss", loss, target=target)
    loss["components"] = [n for n in loss["components"] if n["bom-ref"] != ref]
    loss["dependencies"] = [r for r in loss["dependencies"] if r["ref"] != ref]
    yield emit("removal", loss, target=target, removed=ref, absent=target not in src[1][0].purls)

    choices = []
    for i, (g, reach) in enumerate(src):
        other, candidates = src[1-i]
        versioned = bool(g.root.get("version") or package(g.root.get("purl")))
        for k, p in other.labels.items():
            if p in candidates - reach and k != other.root["bom-ref"]:
                choices.append((versioned, i, p, refs[1-i][k]))
    if not choices:
        skipped.append([a, b, "gain and enriched", "No new destination"])
        return
    versioned, i, p, to = min(choices)
    gain = deepcopy(merged)
    start = roots[i]
    next(r for r in gain["dependencies"] if r["ref"] == start)["dependsOn"].append(to)
    yield emit("gain", gain, target=p)
    if versioned:
        skipped.append([a, b, "enriched", "Eligible gaining roots already versioned"])
        return
    node = next(n for n in [gain["metadata"]["component"], *gain["components"]]
                if n["bom-ref"] == start)
    node["version"] = "1.0.0"
    yield emit("enriched", gain, target=p)



def generate(root, only_controls=False):
    c = cohort(root)
    checker = schema_checker(root)
    src = {r["id"]: source(root / "cache" / (r["id"] + ".json")) for r in c["inputs"]}
    rows, skipped = [], []
    (root / "controls").mkdir(exist_ok=True)
    for a, b in c["pairs"]:
        rows.extend(controls(root, a, b, [src[a], src[b]], checker, skipped))
    if only_controls:
        return rows, skipped
    runs = read(root / "runs" / "runs.json")
    jobs = [(a, b, m) for x, y in c["pairs"] for a, b in [(x, y), (y, x)] for m in MODES]
    require(len(runs) == len(jobs) == 700, "Incomplete real runs")
    for row, (a, b, m) in zip(runs, jobs):
        require((row["left"], row["right"], row["mode"]) == (a, b, m), "Unexpected run")
        if row["merger_exit"] or not row["sha256"]:
            rows.append(dict(row, scope="merger_error"))
        else:
            rows.append(label(row, root / "runs" / row["file"], [src[a], src[b]], checker))
    return rows, skipped


def serialize(root, rows, skipped):
    urls = sorted({p for r in rows for _, _, p in r.get("truth", [])})
    index = {p: i for i, p in enumerate(urls)}
    for r in rows:
        if "truth" in r:
            r["truth"] = [[role, code, index[p]] for role, code, p in r["truth"]]
    data = dict(cohort=sha(root / "cohort.json"), tools=read(root / "runs" / "tools.json"),
                runs=sha(root / "runs" / "runs.json"), skipped=skipped, purls=urls, cases=rows)
    return (json.dumps(data, separators=(",", ":")) + "\n").encode()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("workspace", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    root = args.workspace.resolve()
    cases, skips = generate(root)
    payload = serialize(root, cases, skips)
    dest = root / "labels.json"
    if args.check:
        require(dest.read_bytes() == payload, "Label replay differs")
    else:
        with dest.open("xb") as f:
            f.write(payload)
    print(sha(dest), Counter(r["scope"] for r in cases), len(skips), "ineligible")
