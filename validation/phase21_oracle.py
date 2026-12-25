"""Independent checks of dependency declarations in raw JSON, without SBOMGuard."""
import json
from collections import Counter, defaultdict


def declarations(doc):
    """Yield (code, source, relation, target, all pointers) for each group."""
    copies, fields = defaultdict(list), defaultdict(list)
    for i, row in enumerate(doc.get("dependencies", [])):
        ref = row["ref"]
        path = f"/dependencies/{i}"
        copies[json.dumps(row, sort_keys=True)].append(path)
        for rel in ("dependsOn", "provides"):
            if rel not in row:
                continue
            values = row[rel]
            fields[ref, rel].append((path + "/" + rel, values))
            for target, count in Counter(values).items():
                if count > 1:
                    slots = tuple(f"{path}/{rel}/{j}" for j, v in enumerate(values) if v == target)
                    yield "SG012", ref, rel, target, slots
    for key, paths in copies.items():
        if len(paths) > 1:
            yield "SG010", json.loads(key)["ref"], None, None, tuple(paths)
    for (ref, rel), entries in fields.items():
        if len(entries) > 1 and any(set(values) != set(entries[0][1]) for _, values in entries[1:]):
            yield "SG011", ref, rel, None, tuple(path for path, _ in entries)


def observed(finding):
    data = finding["finding"]["details"]
    return (finding["code"], data["id"], data.get("relation"), data.get("target"),
            tuple(data["paths"]))

