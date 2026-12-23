"""Build and label all 2,600 interventions before any verifier invocation."""
import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from copy import deepcopy
import hashlib
from itertools import combinations
import json
from pathlib import Path

from phase09_run import HERE, require, sha, write
from phase11_labels import read, source, label, newref
from phase15_collect import family, prior
from study import schema_checker

MODES = ("clean", "wrapper", "duplicate", "loss", "removal", "gain", "combined")
LOCKED = ["phase15-plan.md", "phase15-freeze.json", "phase15-pool.json", "phase15-sources.json",
          "phase15-labels.json", "phase15_collect.py", "phase15_labels.py", "phase15_run.py",
          "phase15_score.py", "phase11_score.py", "phase11_labels.py", "phase09_audit.py",
          "phase09_run.py", "phase13_run.py", "phase13_collect.py", "phase11_collect.py", "study.py"]


def cohort(root):
    c = read(root/"cohort.json")
    names, docs, hashes = prior()
    require(c["protocol"] == sha(HERE/"phase15-plan.md") and c["pool"] == sha(HERE/"phase15-pool.json"), "Plan")
    require(len(c["inputs"]) == 150, "Size")
    for r in c["inputs"]:
        path = root/"cache"/(r["id"]+".json")
        key = family(r["source"])
        require(key not in names and r["hash"] not in docs and not hashes.intersection(r["fingerprints"])
                and sha(path) == r["hash"], "Overlap or drift " + key)
        names.add(key)
        docs.add(r["hash"])
        hashes.update(r["fingerprints"])
    return c


def digest(s):
    return hashlib.sha256(("phase15/" + s).encode()).digest()


def pairs(inputs):
    # Minimize reuse first, then spread the pairs across ecosystem combinations.
    choices = {}
    for a, b in combinations(inputs, 2):
        if a["ecosystem"] == b["ecosystem"] or a["generator"] == b["generator"] == "syft":
            continue
        if a["generator"] == "syft" or (b["generator"] != "syft" and digest(a["id"]+b["id"])[0] % 2):
            a, b = b, a
        choices[a["id"], b["id"]] = (tuple(sorted([a["ecosystem"], b["ecosystem"]])), digest(a["id"]+b["id"]))
    used, strata = Counter(), Counter()
    for _ in range(200):
        def cost(pair):
            i, j = pair
            group, tie = choices[pair]
            return max(used[i], used[j]), used[i]+used[j], strata[group], tie
        pair = min(choices, key=cost)
        used.update(pair)
        strata[choices.pop(pair)[0]] += 1
        yield pair
    require(len(used) == 150 and min(used.values()) >= 2, "Pair coverage")


def compact(path, data):
    path.write_bytes((json.dumps(data, separators=(",", ":"))+"\n").encode())


def build(task):
    root, number, (a, b) = task
    checker = schema_checker(root)
    paths = [root/"cache"/(key+".json") for key in (a, b)]
    src = [source(p) for p in paths]
    roots = [newref(i, 0) for i in range(2)]
    base = dict(bomFormat="CycloneDX", specVersion="1.6", version=1, metadata={}, components=[], dependencies=[])
    for i, (g, _) in enumerate(src):
        refs = {n["bom-ref"]:newref(i,j) for j,n in enumerate(g.nodes)}
        for j, node in enumerate(g.nodes):
            n = dict(node, **{"bom-ref":newref(i,j)})
            if i == j == 0:
                base["metadata"]["component"] = n
            else:
                base["components"].append(n)
        for d in read(paths[i])["dependencies"]:
            row = dict(ref=refs[d["ref"]])
            if "dependsOn" in d:
                row["dependsOn"] = [refs[x] for x in d["dependsOn"]]
            base["dependencies"].append(row)
    base["components"].sort(key=lambda n:digest(str(number)+n["bom-ref"]))
    g, reachable = src[0]
    count = Counter(g.labels.values())
    targets = [(newref(0,j),g.labels[n["bom-ref"]]) for j,n in enumerate(g.nodes)
               if j and g.labels[n["bom-ref"]] in reachable - src[1][0].purls and count[g.labels[n["bom-ref"]]] == 1]
    targets.sort(key=lambda x:digest(str(number)+x[1]))
    require(len(targets) >= 4, "Insufficient distinct targets " + a)
    results = []
    def emit(mode, doc, **fields):
        path = root/"controls"/f"p{number:03}-{len(results):02}-{mode}.json"
        compact(path, doc)
        row = dict(pair=number, left=a, right=b, mode=mode, file=path.name, sha256=sha(path), **fields)
        row = label(row, path, src, checker, roots)
        require(row["scope"] == "scored" and bool(row["truth"]) == (mode not in MODES[:3]), path.name)
        directions = {c for _, c, _ in row["truth"]}
        require(mode != "combined" or directions == {"SG008","SG009"}, "Combined intervention")
        results.append(row)

    emit("clean", base)
    wrapper = deepcopy(base)
    wrapper["components"].append(wrapper["metadata"]["component"])
    wrapper["metadata"]["component"] = {"type":"application","name":"study-aggregate","version":"1","bom-ref":"wrapper"}
    wrapper["dependencies"].append(dict(ref="wrapper", dependsOn=roots))
    emit("wrapper", wrapper)
    dup = deepcopy(base)
    clone = next(n for n in dup["components"] if n["bom-ref"] == targets[0][0])
    dup["components"].insert(0, dict(clone, **{"bom-ref":"competing-copy"}))
    emit("duplicate", dup, competing=targets[0][0])

    def cut(ref):
        d = deepcopy(base)
        for edge in d["dependencies"]:
            if "dependsOn" in edge:
                edge["dependsOn"] = [x for x in edge["dependsOn"] if x != ref]
        return d

    def attach(d, ref):
        link = next((x for x in d["dependencies"] if x["ref"] == roots[1]), None)
        if link is None:
            link = dict(ref=roots[1])
            d["dependencies"].append(link)
        link.setdefault("dependsOn", []).append(ref)
        return d

    for ref, url in targets[:2]:
        d = cut(ref)
        emit("loss", d, target=url)
        d["components"] = [n for n in d["components"] if n["bom-ref"] != ref]
        d["dependencies"] = [x for x in d["dependencies"] if x["ref"] != ref]
        emit("removal", d, target=url, removed=ref, absent=True)
    for k, (ref, url) in enumerate(targets[:3]):
        d = attach(deepcopy(base), ref)
        peer = next(x for x in d["components"] if x["bom-ref"] == roots[1])
        enriched = k == 2 and not peer.get("version") and peer.get("purl") is None
        if enriched:
            peer["version"] = "1.0.0"
        emit("gain", d, target=url, enriched=enriched)
        emit("combined", attach(cut(targets[k+1][0]), ref), target=url, cut=targets[k+1][1])
    require(len({r["sha256"] for r in results}) == 13, "Duplicate intervention")
    return results


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("root", type=Path)
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    root = args.root.resolve()
    c = cohort(root)
    (root/"controls").mkdir(exist_ok=True)
    tasks = [(root,i,pair) for i,pair in enumerate(pairs(c["inputs"]))]
    rows = []
    with ProcessPoolExecutor(args.jobs) as pool:
        for batch in pool.map(build, tasks):
            rows.extend(batch)
            if len(rows) % 260 == 0:
                print("Labeled", len(rows), flush=True)
    urls = sorted({p for r in rows for _,_,p in r["truth"]})
    index = {p:i for i,p in enumerate(urls)}
    for r in rows:
        r["truth"] = [[role, code, index[p]] for role,code,p in r["truth"]]
    require(len({r["sha256"] for r in rows}) == 2600 and sum(bool(r["truth"]) for r in rows) == 2000, "Counts")
    data = dict(cohort=sha(root/"cohort.json"), purls=urls, cases=rows)
    compact(root/"labels.json", data)
    for name, path in [("sources","cohort.json"),("labels","labels.json")]:
        public = HERE/f"phase15-{name}.json"
        if not args.check:
            public.write_bytes((root/path).read_bytes())
        require(sha(public)==sha(root/path), name)
    lock = {name:sha(HERE/name) for name in LOCKED}
    if args.check:
        require(read(HERE/"phase15-lock.json")==lock, "Protocol drift")
    else:
        write(HERE/"phase15-lock.json", lock)


if __name__ == "__main__":
    main()
