"""Ten targeted cases on each of the 200 Phase 15 clean merges.

Expected field and pointer groups come from the edits, without consulting either
verifier or the independent raw-JSON scanner. The documents are reused baselines.
"""
from copy import deepcopy
from pathlib import Path
import hashlib
import json

HERE = Path(__file__).resolve().parent


def cases(base):
    rows = base["dependencies"]
    assert len({row["ref"] for row in rows}) == len(rows)
    i, original = next((i, r) for i, r in enumerate(rows) if r.get("dependsOn"))
    source = original["ref"]
    targets = original["dependsOn"]
    first = targets[0]
    second = next(row["ref"] for row in rows if row["ref"] not in (source, first))
    a = f"/dependencies/{i}"
    b = f"/dependencies/{len(rows)}"

    def change(row, *extra):
        doc = deepcopy(base)
        doc["dependencies"][i] = row
        doc["dependencies"].extend(extra)
        return doc

    for rel in ("dependsOn", "provides"):
        row = {"ref": source, rel: [first, second]}
        yield rel + "-copy", change(row, dict(reversed(list(row.items())))), [
            ("SG010", source, None, None, (a, b))]
        yield rel + "-conflict", change(row, {"ref": source, rel: []}), [
            ("SG011", source, rel, None, (f"{a}/{rel}", f"{b}/{rel}"))]
        repeated = {"ref": source, rel: [first, second, first, first]}
        yield rel + "-repeat", change(repeated), [
            ("SG012", source, rel, first, tuple(f"{a}/{rel}/{n}" for n in (0, 2, 3)))]
        yield rel + "-permutation", change(row, {"ref": source, rel: [second, first]}), []
    yield "distinct-relations", change({"ref": source, "dependsOn": [first]},
                                      {"ref": source, "provides": [first]}), []
    yield "omitted-vs-empty", change({"ref": source}, {"ref": source, "dependsOn": []}), []


def generate(root):
    labels = json.loads((HERE / "phase15-labels.json").read_bytes())
    for r in labels["cases"]:
        if r["mode"] != "clean":
            continue
        data = (root / "controls" / r["file"]).read_bytes()
        assert hashlib.sha256(data).hexdigest() == r["sha256"]
        for name, doc, expected in cases(json.loads(data)):
            yield r, name, doc, expected

