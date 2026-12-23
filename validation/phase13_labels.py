"""Freeze held-out cases before invoking either binary."""
import argparse
from collections import Counter
from copy import deepcopy
import hashlib
from itertools import combinations
from pathlib import Path

from mergers import MODES
from phase09_audit import Inventory, package
from phase09_run import HERE, require, sha, write
from phase11_labels import label, newref, read, serialize, source
from phase13_collect import PLAN, POOL, family, prior
from study import schema_checker


def cohort(root):
    c = read(root / "cohort.json")
    require(c["protocol"] == PLAN == sha(HERE / "phase13-plan.md"), "Protocol")
    for key in ("freeze", "pool"):
        require(c[key] == sha(HERE / ("phase13-" + key + ".json")), key)
    require(c["npm_lock"] == sha(HERE / "phase13-npm-lock.json"), "Generator lock")
    names, hashes, artifacts = prior()
    fp = {k.split("@")[-1] for k in artifacts if k}
    groups = {}
    for r in c["inputs"]:
        repo = family(r["source"])
        files = {k.split("@")[-1] for k in r["fingerprints"]}
        require(repo not in names and r["hash"] not in hashes and not files & fp, "Repeated input " + repo)
        require(sha(root/"cache"/(r["id"]+".json")) == r["hash"], "Input drift")
        names.add(repo)
        hashes.add(r["hash"])
        fp.update(files)
        groups[r["id"]] = r["ecosystem"]
    require(Counter(groups.values()) == Counter({k:20 for k in POOL}), "Group sizes")
    require(Counter(x["generator"] for x in c["inputs"]) == Counter(
        {"trivy":60, "syft":20, "cyclonedx-npm":20}), "Generators")
    require(Counter(x for pair in c["pairs"] for x in pair) == Counter(groups.keys()), "Input reuse")
    require(Counter(tuple(sorted((groups[a], groups[b]))) for a,b in c["pairs"]) ==
            Counter({k:5 for k in combinations(sorted(POOL),2)}), "Pair balance")
    return c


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
            declaration = dict(ref=names[row["ref"]])
            if "dependsOn" in row:
                declaration["dependsOn"] = [names[x] for x in row["dependsOn"]]
            if "provides" in row:
                declaration["provides"] = []
            merged["dependencies"].append(declaration)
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
        if "dependsOn" in row:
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
    declaration = next((r for r in gain["dependencies"] if r["ref"] == start), None)
    if declaration is None:
        declaration = dict(ref=start)
        gain["dependencies"].append(declaration)
    declaration.setdefault("dependsOn", []).append(to)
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
