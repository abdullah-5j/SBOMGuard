"""Probe the policy on clean Phase 15 inputs containing repeated npm packages."""
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory

from phase21_replay import run


def variants(doc):
    groups = defaultdict(list)
    for n in doc["components"]:
        if n.get("purl", "").startswith("pkg:npm/"):
            groups[n["purl"]].append(n)
    copies = {n["bom-ref"]: group for group in groups.values() if len(group) > 1
              for n in group}
    if not copies:
        return

    # Change a single endpoint while preserving the target package and version.
    for row in doc["dependencies"]:
        targets = row.get("dependsOn", [])
        for i, ref in enumerate(targets):
            other = next((n for n in copies.get(ref, []) if n["bom-ref"] not in targets
                          and n["bom-ref"] != row["ref"]), None)
            if other:
                first = next(n for n in copies[ref] if n["bom-ref"] == ref)
                break
        else:
            continue
        break
    else:
        raise ValueError("No distinguishable copies for a redirect")

    def path(n):
        return next(p for p in n["properties"] if p["name"] == "cdx:npm:package:path")

    targets[i] = other["bom-ref"]
    yield "redirect"
    targets[i] = ref
    x, y = path(first), path(other)
    x["value"], y["value"] = y["value"], x["value"]
    yield "swap paths"
    x["value"], y["value"] = y["value"], x["value"]
    original = x["value"]
    x["value"] = y["value"]
    yield "colliding paths"
    del x["value"]
    yield "missing path"
    x["value"] = original
    first["properties"].append(dict(x))
    yield "duplicate property"
    first["properties"].pop()
    row.setdefault("provides", []).append(other["bom-ref"])
    yield "extra provides"


def probe(root, study, exe, output):
    cases = json.loads((study / "plan.json").read_bytes())
    stats = Counter()
    with TemporaryDirectory(dir=output.parent) as temp, output.open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["case", "probe", "graph", "assembly"])
        for group, label, paths in cases:
            if group != "15" or not label.endswith("-clean.json"):
                continue
            a, b, m = [root / p for p in paths]
            doc = json.loads(m.read_bytes())
            jobs, names = [], []
            for i, name in enumerate(variants(doc)):
                path = Path(temp) / f"{i}.json"
                path.write_text(json.dumps(doc), encoding="utf8")
                names.append(name)
                jobs.append((a, b, path))
            if not jobs:
                continue
            jobs.append((b, a, m))
            names.append("clean reversed")
            for name, result in zip(names, run(exe, jobs, temp), strict=True):
                exits = result["policies"][2:]
                writer.writerow([label, name, *exits])
                stats[name, tuple(exits)] += 1
    print(stats)
    assert sum(stats.values()) == 546
    for (name, exits), count in stats.items():
        assert count == 78
        assert exits == ((0, 0) if name == "clean reversed" else (1, 1))


if __name__ == "__main__":
    probe(*(Path(p).resolve() for p in sys.argv[1:]))

