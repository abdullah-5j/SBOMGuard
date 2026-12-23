"""Check contextual matches against known placements and deliberately ambiguous cases."""
import argparse
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import tempfile

from compare import digest, evidence_matches
from study import controls, inputs, invoke

HERE = Path(__file__).resolve().parent
ROOT = "/metadata/component"
LEAF = "/components/0"


def read(path):
    return json.loads(path.read_bytes())


def verify(exe, *files):
    code, report, err = invoke(exe, "verify", *files)
    if code == 2 or report.get("exit_code") != code:
        raise RuntimeError(err or "Unexpected verifier status")
    return report


def paired(data):
    # controls() appends two components, leaving all original definition pointers intact.
    old = read(HERE / "phase06-comparison.json")
    indexed = {(r["input"], r["case"]): r for r in old["trials"]}
    matches = []
    for r in data["trials"]:
        key = r["input"], r["case"]
        previous = indexed.pop(key)
        if (previous["merged_sha256"] != r["merged_sha256"] or
                previous["candidate"] != r["baseline"]):
            raise ValueError(f"Baseline mismatch on {key}")
        if r["baseline"].get("exact") and not r["candidate"]["exact"]:
            raise ValueError(f"Lost detection on {key}")
        for m in r["candidate"]["selections"]:
            if m["role"] != "source_a" or m["source"] != m["merged"] or m["status"] != "contextual":
                raise ValueError(f"Unexpected assignment on {key}")
            matches.append(dict(input=key[0], case=key[1], pointer=m["source"]))
    if indexed or len(data["trials"]) != 50:
        raise ValueError("Incomplete paired replay")
    return matches


def component(name, **extra):
    return {"name": name, "type": "library", "bom-ref": name, **extra}


def document(*nodes, root=None):
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": list(nodes)}
    if root is not None:
        doc["metadata"] = {"component": root}
    return doc


def challenges():
    item = component("lib", purl="pkg:generic/lib?arch=x64")
    renamed = {**item, "bom-ref": "new"}
    source = document(root=item)
    yield "rewritten root ID", source, document(root=renamed), ROOT
    yield "root moved to top level", source, document(renamed), None
    yield "unanchored equal IDs", document(item), document(item), None
    yield "qualifier conflict", source, document(root=dict(renamed, purl="pkg:generic/lib?arch=arm")), None
    yield "root with competing occurrence", source, document(item, root=renamed), None
    yield "missing local reference", source, document(root={k: v for k, v in item.items() if k != "bom-ref"}), None
    yield "name only", document(root=component("lib")), document(root=component("lib")), None
    yield "source competition", document(item, root=renamed), document(root=item), None
    yield "duplicate output ID", source, document(component("new", version="2"), root=renamed), None
    parent = component("parent", version="1", components=[item])
    other = component("other", version="1")
    nested = dict(parent, components=[renamed])
    yield "reordered parent", document(parent, other), document(other, nested), "/components/1/components/0"
    yield "changed parent", document(parent, other), document(dict(other, components=[renamed]),
          component("parent", version="1")), None
    h = {"alg": "SHA-256", "content": "a" * 64}
    enriched = {"alg": "SHA-512", "content": "b" * 128}
    left = document(dict(item, hashes=[h]))
    yield "digest enrichment", left, document(dict(renamed, hashes=[h, enriched])), LEAF
    yield "digest conflict", left, document(dict(renamed, hashes=[dict(h, content="c" * 64)])), None
    weak = {"alg": "SHA-1", "content": "a" * 40}
    yield "weak overlap only", document(dict(item, hashes=[weak])), document(dict(renamed, hashes=[weak, enriched])), None
    parent = component("caller", version="1")
    a = document(item, parent)
    a["dependencies"] = [{"ref": "caller", "dependsOn": ["lib"]}]
    out = document(dict(renamed, hashes=[h]), dict(item, hashes=[enriched]), parent)
    out["dependencies"] = [{"ref": "caller", "dependsOn": ["new"]}]
    yield "misleading incoming edge", a, out, None
    out = deepcopy(out)
    out["components"].reverse()
    yield "misleading edge reversed order", a, out, None
    a = document(item, parent)
    a["dependencies"] = [{"ref": "lib", "dependsOn": ["caller"]}]
    out["dependencies"] = [{"ref": "new", "dependsOn": ["caller"]}]
    yield "misleading outgoing edge", a, out, None


def stress(exe, tmp):
    files = [tmp / name for name in ("a.json", "b.json", "merged.json")]
    partner = component("companion", version="1")
    results = []
    for label, a, merged, expected in challenges():
        merged["components"].append(partner)
        for path, doc in zip(files, (a, document(partner), merged)):
            path.write_text(json.dumps(doc), encoding="utf8")
        report = verify(exe, *files)
        m, = [m for m in report["mappings"] if m["sources"][0]["package"]["name"] == "lib"]
        if (m["selected"] != expected or
                (expected and m["status"] != "contextual") or
                (not expected and m["status"] not in ("missing", "blocked", "ambiguous"))):
            raise ValueError(f"{label} expected {expected}, got {m}")
        results.append(dict(case=label, expected=expected, selected=m["selected"], status=m["status"]))
    return results


def assisted(exe, cache, tmp):
    # Known placement from the generator. Never feed this into the paired score.
    path = cache / "npm-local.json"
    doc = read(path)
    index, row = next((i, r) for i, r in enumerate(doc["dependencies"]) if r.get("dependsOn"))
    ref = row["dependsOn"][0]
    pos, = [i for i, c in enumerate(doc["components"]) if c["bom-ref"] == ref]
    pointer = f"/components/{pos}"
    hint = tmp / "hint.json"
    hint.write_text(json.dumps([dict(source="source_a", source_pointer=pointer, source_ref=ref,
                                    merged_pointer=pointer, merged_ref=ref)]), encoding="utf8")

    def run(_, *files):
        report = verify(exe, *files, "--mapping", hint)
        if sum(m["status"] == "supplied" for m in report["mappings"]) != 1:
            raise ValueError("Expected one explicit mapping")
        return report

    trials = controls(None, path, tmp, verify_case=run)
    return {case: (r["verdict"] == "Pass" if case == "clean" else
                   r["verdict"] == "Inconsistent" and any(evidence_matches(f, case, row, index)
                                                          for f in r["findings"]))
            for case, r in trials.items()}


def at(doc, pointer):
    for part in pointer.split("/")[1:]:
        doc = doc[int(part)] if isinstance(doc, list) else doc[part]
    return doc


def archives(exe, cache, runs):
    # Cross-check fields on the raw objects, including IDs ignored by automatic matching.
    rows = read(runs / "runs.json")
    prior = {r["file"]: r for r in read(HERE / "phase06-study.json")["merges"]}
    selected, unique = {}, set()
    for r in rows:
        name = r["file"]
        paths = [cache / (r[k] + ".json") for k in ("left", "right")] + [runs / name]
        report = verify(exe, *paths)
        if prior.pop(name)["verdict"] != report["verdict"]:
            raise ValueError(f"Changed archived verdict for {name}")
        choices = [m for m in report["mappings"] if m["selected"]]
        if not choices:
            continue
        selected[name] = len(choices)
        a, b, out = map(read, paths)
        for m in choices:
            src, = m["sources"]
            original = at(a if src["document"] == "source_a" else b, src["pointer"])
            merged = at(out, m["selected"])
            fields = ("type", "name", "version", "purl", "bom-ref")
            def signature(node):
                return tuple(node.get(k) for k in fields) + (tuple(sorted(
                    (h["alg"], h["content"]) for h in node.get("hashes", []))),)
            if signature(original) != signature(merged):
                raise ValueError(f"Raw record disagreement in {name} at {m['selected']}")
            unique.add(signature(original))
    if prior:
        raise ValueError("Incomplete archive")
    return dict(unchanged_verdicts=len(rows), selections=selected, distinct_signatures=len(unique))


def main():
    p = argparse.ArgumentParser()
    for arg in ("binary", "comparison", "cache", "output"):
        p.add_argument(arg, type=Path)
    p.add_argument("--runs", type=Path)
    args = p.parse_args()
    data = read(args.comparison)
    if digest(args.binary) != data["executables"]["candidate"]:
        raise ValueError("Use the same candidate executable that generated the paired replay")
    list(inputs(args.cache, False))
    result = {"candidate_sha256": digest(args.binary), "paired_matches": paired(data)}
    with tempfile.TemporaryDirectory() as d:
        result["challenges"] = stress(args.binary, Path(d))
        result["assisted_npm_local"] = assisted(args.binary, args.cache, Path(d))
    if args.runs:
        result["archive_cross_check"] = archives(args.binary, args.cache, args.runs)
    print(len(result["paired_matches"]), "paired placements verified")
    print(Counter(r["status"] for r in result["challenges"]), result["assisted_npm_local"])
    print(result.get("archive_cross_check"))
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf8")


if __name__ == "__main__":
    main()
