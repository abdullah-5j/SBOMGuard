"""Replay the pinned corpus. External documents live in an opt-in local cache."""
import argparse
from collections import Counter
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from urllib.request import urlopen

SOURCES = Path(__file__).with_name("sources.json")


def inputs(cache, download):
    cache.mkdir(exist_ok=True, parents=True)
    manifest = json.loads(SOURCES.read_bytes())
    for entry in manifest:
        path = cache / (entry["id"] + ".json")
        if not path.is_file() and download:
            with urlopen(entry["url"], timeout=60) as response:
                data = response.read(16 * 1024 * 1024)
            if hashlib.sha256(data).hexdigest() != entry["sha256"]:
                raise ValueError(f"Digest mismatch on download for {path}")
            path.write_bytes(data)
        if hashlib.sha256(path.read_bytes()).hexdigest() != entry["sha256"]:
            raise ValueError(f"Digest mismatch for {path}")
    return manifest


def schema_checker(cache):
    import jsonschema_rs as js
    resources = [("http://cyclonedx.org/schema/" + f.name, json.loads(f.read_bytes()))
                 for f in (cache / "spdx.schema.json", cache / "jsf-0.82.schema.json")]
    return js.Draft7Validator(json.loads((cache / "bom-1.6.schema.json").read_bytes()),
                              registry=js.Registry(resources), offline=True)


def invoke(binary, *args):
    proc = subprocess.run([binary, *args, "--json"], capture_output=True, timeout=90)
    if proc.returncode not in (0, 1, 2):
        raise RuntimeError(f"Unexpected exit {proc.returncode}")
    return proc.returncode, json.loads(proc.stdout) if proc.stdout else {}, proc.stderr.decode()[:150]


def verify(binary, a, b, merged):
    code, report, err = invoke(binary, "verify", a, b, merged)
    if code == 2:
        return {"verdict": "InputError", "error": err}
    if report.get("exit_code") != code:
        raise RuntimeError("CLI report disagrees with exit status")
    return {"verdict": report["verdict"], "edges_checked": report["edges_checked"],
            "modules_checked": sum(m["skipped_reason"] is None for m in report["modules"]),
            "codes": dict(sorted(Counter(d["code"] for d in report["findings"]).items()))}


def controls(binary, source, tmp, verify_case=verify):
    # Add a disjoint companion inventory. All original IDs and declarations survive.
    def node(name):
        return {"type": "library", "version": "1", "name": name, "bom-ref": name}

    b = {"bomFormat": "CycloneDX", "specVersion": "1.6",
         "components": [node("sbomguard-probe"), node("sbomguard-leaf")],
         "dependencies": [{"ref": "sbomguard-probe", "dependsOn": ["sbomguard-leaf"]}]}
    companion = tmp / "companion.json"
    companion.write_text(json.dumps(b), encoding="utf8")
    original = json.loads(source.read_bytes())
    if "sbomguard-probe" in json.dumps(original) or "sbomguard-leaf" in json.dumps(original):
        raise ValueError("Companion ID collision")
    original.setdefault("components", []).extend(b["components"])
    rows = original.setdefault("dependencies", [])
    chosen = next((i for i, row in enumerate(rows) if row.get("dependsOn")), None)
    rows.extend(b["dependencies"])
    result = {}
    for case in ("clean", "lost", "redirect", "dangling"):
        doc = copy.deepcopy(original)
        if case != "clean":
            if chosen is None:
                continue
            targets = doc["dependencies"][chosen]["dependsOn"]
            if case == "lost":
                targets.pop(0)
            else:
                targets[0] = "sbomguard-leaf" if case == "redirect" else "sbomguard-absent"
        merged = tmp / "output.json"
        merged.write_text(json.dumps(doc), encoding="utf8")
        result[case] = verify_case(binary, source, companion, merged)
    return result


def count_tree(nodes, field):
    return sum(1 + count_tree(n.get(field, []), field) for n in nodes)


def inspect(binary, path, entry, checker):
    doc = json.loads(path.read_bytes())
    if doc["specVersion"] != entry["spec"]:
        raise ValueError("Unexpected input version")
    code, report, err = invoke(binary, "inspect", path)
    if entry["category"] == "boundary":
        if code != 2 or "1.6" not in err:
            raise ValueError(f"Unexpected version handling for {path}")
        return {"exit": code, "expected_rejection": True}
    if code != 0 or not checker.is_valid(doc):
        raise ValueError(f"Invalid fixture or inspection failure for {path} {err}")
    root = doc.get("metadata", {}).get("component")
    total = count_tree(doc.get("components", []) + ([root] if root else []), "components")
    total += count_tree(doc.get("services", []), "services")
    if total != len(report["nodes"]) or total != len({n["pointer"] for n in report["nodes"]}):
        raise ValueError("Inventory count mismatch")
    for n in report["nodes"]:
        value = doc
        for key in n["pointer"].split("/")[1:]:
            value = value[int(key) if isinstance(value, list) else key]
        if (value["name"], value.get("bom-ref"), value.get("version"), value.get("purl")) != (
                n["package"]["name"], n["bom_ref"], n["declared_version"], n["raw_purl"]):
            raise ValueError("Source projection mismatch")
    rows = doc.get("dependencies", [])
    decoded = report["dependencies"] or []
    for row, parsed in zip(rows, decoded, strict=True):
        for key, attr in (("dependsOn", "depends_on"), ("provides", "provides")):
            targets = [r["id"] for r in parsed[attr]] if parsed[attr] is not None else None
            if row["ref"] != parsed["source"]["id"] or row.get(key) != targets:
                raise ValueError("Relationship projection mismatch")
    return {"exit": code, "nodes": total, "declarations": len(rows),
            "depends_on": sum(len(row.get("dependsOn", [])) for row in rows),
            "weak": sum(bool(n["identity_issue"]) for n in report["nodes"])}


def run(args):
    manifest = inputs(args.cache, args.download)
    checker = schema_checker(args.cache)
    report = {"version": subprocess.check_output([args.binary, "--version"], text=True).strip(),
              "inputs": {}, "controls": {}, "merges": []}
    with tempfile.TemporaryDirectory() as tmp:
        for entry in manifest:
            if entry["category"] == "schema":
                continue
            name = entry["id"]
            path = args.cache / (name + ".json")
            report["inputs"][name] = inspect(args.binary, path, entry, checker)
            if entry["spec"] == "1.6":
                report["controls"][name] = controls(args.binary, path, Path(tmp))
    if args.runs:
        for row in json.loads((args.runs / "runs.json").read_bytes()):
            if row["merger_exit"] == 0:
                merged = args.runs / row["file"]
                row["schema_valid"] = checker.is_valid(json.loads(merged.read_bytes()))
                row.update(verify(args.binary, args.cache / (row["left"] + ".json"),
                                  args.cache / (row["right"] + ".json"), merged))
            report["merges"].append(row)
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("cache", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--download", action="store_true", help="Retrieve only missing pinned inputs")
    parser.add_argument("--runs", type=Path, help="Output folder from mergers.py")
    parser.add_argument("--check", action="store_true", help="Compare with the checked-in expectations")
    args = parser.parse_args()
    result = run(args)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf8")
    print(len(result["inputs"]), "inputs,", len(result["controls"]), "control groups")
    for case in ("clean", "lost", "redirect", "dangling"):
        print(case, Counter(group[case]["verdict"] for group in result["controls"].values() if case in group))
    print("Mergers", Counter(row.get("verdict", "Failed") for row in result["merges"]))
    if args.check:
        filename = {"sbomguard 0.1.0-rc.1": "results.json",
                    "sbomguard 0.1.0-rc.2": "phase06-study.json"}.get(result["version"], "phase07-study.json")
        expected = json.loads(SOURCES.with_name(filename).read_bytes())
        for field in (["inputs", "controls", "merges"] if args.runs else ["inputs", "controls"]):
            if expected[field] != result[field]:
                raise SystemExit(f"Changed {field}. Inspect the output before updating expectations.")


if __name__ == "__main__":
    main()
