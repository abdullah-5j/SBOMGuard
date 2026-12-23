"""Deterministic Phase 08 graph fixtures. No SBOMGuard results enter the generator."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
from urllib.request import urlopen

from study import schema_checker, SOURCES

HERE = Path(__file__).resolve().parent
MANIFEST = HERE / "phase08-sources.json"
ROOT = "/metadata/component"
TWIN = "sg8-companion"
ABSENT = "sg8-undefined"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def dump(doc):
    return json.dumps(doc, separators=(",", ":"), ensure_ascii=False).encode()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def corpus(cache, download):
    cache.mkdir(parents=True, exist_ok=True)
    previous = json.loads(SOURCES.read_bytes())
    rows = json.loads(MANIFEST.read_bytes())
    require(len(rows) == 100 and all(len({r[k] for r in rows}) == 100
            for k in ("id", "repo", "url", "sha256")), "Repeated or missing inventory")
    require(not ({r["sha256"] for r in rows} & {r["sha256"] for r in previous}), "Old document")
    for r in [x for x in previous if x["id"].endswith(".schema")] + rows:
        path = cache / (r["sha256"] + ".json")
        if download and not path.exists():
            with urlopen(r["url"], timeout=60) as stream:
                data = stream.read(16 * 1024 * 1024)
            require(sha(data) == r["sha256"], "Unexpected download for " + r["id"])
            path.write_bytes(data)
        require(sha(path.read_bytes()) == r["sha256"], "Digest mismatch for " + r["id"])
        if r["id"].endswith(".schema"):
            (cache / (r["id"] + ".json")).write_bytes(path.read_bytes())
    validator = schema_checker(cache)
    for r in rows:
        doc = json.loads((cache / (r["sha256"] + ".json")).read_bytes())
        require(validator.is_valid(doc) and doc["specVersion"] == "1.6", r["id"])
        require(r["vcs"] in [v["url"] for v in doc["metadata"]["component"]["externalReferences"]
                             if v["type"] == "vcs"], "Unexpected VCS")
    return rows


def definitions(doc):
    result = {f"/components/{i}": n for i, n in enumerate(doc["components"])}
    if "metadata" in doc:
        result[ROOT] = doc["metadata"]["component"]
    return result


def generate(a, entry):
    seed = "SBOMGuard/08/" + entry["sha256"] + "/"

    def rank(key):
        return sha((seed + key).encode())

    nodes = definitions(a)
    by_id = {n["bom-ref"]: p for p, n in nodes.items()}
    edges = [(i, j, row["ref"], ref) for i, row in enumerate(a["dependencies"])
             for j, ref in enumerate(row.get("dependsOn", []))]
    require(len(edges) == entry["edges"] and len(nodes) == entry["nodes"] == len(by_id),
            "Input counts differ")
    require(len({e[2:] for e in edges}) == len(edges) and TWIN not in by_id, "Duplicate key")
    edges.sort(key=lambda e: rank(f"edge/{e[0]}/{e[1]}"))

    def strong(e):
        n = nodes[by_id[e[3]]]
        hashes = {h["alg"] for h in n.get("hashes", [])}
        return by_id[e[3]] != ROOT and n.get("purl") and len(hashes) > 1 and "SHA-256" in hashes

    special = next(e for e in edges if strong(e))
    edges.remove(special)
    target = by_id[special[3]]
    original = nodes[target]
    twin = {k: original[k] for k in ("type", "name", "group", "version", "purl", "cpe") if k in original}
    twin.update({"bom-ref": TWIN, "hashes": [{"alg": "SHA-256", "content": rank("alternate")}]})
    require(twin["hashes"][0] not in original["hashes"], "Expected a distinct digest")
    b = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": [twin]}
    ordered = [("source_a", p, n) for p, n in nodes.items() if p != ROOT]
    ordered.append(("source_b", "/components/0", twin))
    ordered.sort(key=lambda x: rank("order/" + x[0] + x[1]))
    ordered.append(("source_a", ROOT, nodes[ROOT]))
    truth, renamed = {}, {}
    base = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": [], "metadata": {}, "dependencies": []}
    for index, (role, pointer, node) in enumerate(ordered):
        clone = deepcopy(node)
        key = "sg8-" + rank("ref/" + role + pointer)[:20]
        renamed[node["bom-ref"]] = clone["bom-ref"] = key
        if role == "source_a" and pointer == target:
            clone["hashes"] = [h for h in clone["hashes"] if h["alg"] == "SHA-256"]
        if pointer == ROOT:
            base["metadata"]["component"] = clone
            outp = ROOT
        else:
            base["components"].append(clone)
            outp = f"/components/{index}"
        truth[role, pointer] = (outp, key)
    require(len(set(renamed.values())) == len(ordered) and not set(renamed.values()) & set(renamed),
            "Rewritten IDs collided")
    for row in a["dependencies"]:
        base["dependencies"].append({"ref": renamed[row["ref"]],
                                     "dependsOn": [renamed[x] for x in row.get("dependsOn", [])]})

    def mutate(case, e, new):
        i, j, source, dest = e
        changed = deepcopy(base)
        refs = changed["dependencies"][i]["dependsOn"]
        require(refs[j] == renamed[dest], "Wrong target selected")
        if new is None:
            refs.pop(j)
        else:
            require(new not in refs and new != renamed[source], "Redundant edit")
            refs[j] = new
        prefix = f"/dependencies/{i}"
        label = dict(case=case, declaration=prefix, index=j, old_from=source, old_to=dest,
                     from_pointer=by_id[source], to_pointer=by_id[dest],
                     new_from=renamed[source], new_to=new)
        if new is not None and new != ABSENT:
            label["new_pointer"] = next(p for p, ref in truth.values() if ref == new)
        return changed, label

    yield a, b, base, truth, target, {"case": "clean"}
    for i, j, source, dest in edges[:3]:
        e = i, j, source, dest
        existing = {x for row in a["dependencies"] if row["ref"] == source for x in row.get("dependsOn", [])}
        choices = [k for k in by_id if k != source and k not in existing and by_id[k] != ROOT]
        replacement = min(choices, key=lambda k: rank(f"replacement/{i}/{j}/" + k), default=TWIN)
        for case, new in [("delete", None), ("redirect", renamed[replacement]), ("dangling", ABSENT)]:
            doc, label = mutate(case, e, new)
            if case == "redirect":
                label["companion_fallback"] = replacement == TWIN
            yield a, b, doc, truth, target, label
    switched, label = mutate("twin", special, renamed[TWIN])
    yield a, b, switched, truth, target, label
    weak = deepcopy(a)
    del definitions(weak)[target]["hashes"]
    yield weak, b, base, truth, target, {"case": "weak_clean"}
    yield weak, b, switched, truth, target, dict(label, case="weak_twin")
