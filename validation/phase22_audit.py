"""Compare newly permitted cases directly from the three raw documents."""
import csv
import json
import sys
from collections import Counter
from pathlib import Path


def key(node):
    path = [p["value"] for p in node.get("properties", [])
            if p["name"] == "cdx:npm:package:path"]
    hashes = sorted((d["alg"], d["content"]) for d in node.get("hashes", []))
    return json.dumps([[node.get(k) for k in ("type", "group", "name", "version", "purl", "cpe")],
                       hashes, path], ensure_ascii=False)


def rows(doc):
    nodes = {}

    def visit(node):
        ref = node["bom-ref"]
        assert ref not in nodes
        nodes[ref] = key(node)
        for child in node.get("components", []):
            visit(child)

    assert not doc.get("services")
    visit(doc["metadata"]["component"])
    for n in doc.get("components", []):
        visit(n)
    graph = {}
    for row in doc["dependencies"]:
        origin = nodes[row["ref"]]
        assert origin not in graph
        graph[origin] = {k: sorted(nodes[x] for x in row[k])
                         for k in ("dependsOn", "provides") if k in row}
    assert len(set(nodes.values())) == len(nodes)
    return set(nodes.values()), graph


def verify(a, b, merged, assembly_only):
    roots = sorted(key(d["metadata"]["component"]) for d in (a, b))
    left, x = rows(a)
    right, y = rows(b)
    assert not left & right
    want = x | y
    nodes, got = rows(merged)
    top = key(merged["metadata"]["component"])
    if top not in roots:
        nodes.remove(top)
        if top in got:
            assert got.pop(top) == {"dependsOn": roots}
        else:
            assert sorted(key(n) for n in merged["metadata"]["component"]["components"]) == roots
    else:
        assert not assembly_only
    assert nodes == left | right
    assert got.keys() <= want.keys()
    omitted = 0
    for node, row in want.items():
        if got.get(node) != row:
            assert assembly_only and row == {"dependsOn": []} and got.get(node) in (None, {})
            omitted += 1
    return omitted


def audit(root, study, folder):
    counts = Counter()
    plan = json.loads((study / "plan.json").read_bytes())
    with (folder / "decisions.csv").open(encoding="utf8") as f:
        for i, case in enumerate(csv.DictReader(f)):
            if case["rc8"] == case["rc9"]:
                continue
            group, label, paths = plan[i]
            assert (group, label) == (case["group"], case["label"])
            try:
                n = verify(*(json.loads((root / p).read_bytes()) for p in paths),
                           assembly_only=case["rc9"] == "0110")
            except (KeyError, AssertionError) as exc:
                raise ValueError((group, label)) from exc
            counts["omitted_empty_leaves"] += n
            counts["assembly_only" if n else "exact"] += 1
    print(counts)
    (folder / "audit.json").write_text(json.dumps(counts, indent=2) + "\n")


if __name__ == "__main__":
    audit(*map(Path, sys.argv[1:]))

