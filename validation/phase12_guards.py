"""Additional root-resolution checks, kept outside the 945 paired cases."""
import argparse
from collections import Counter
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

from phase09_audit import ROLES
from phase09_run import HERE, require, sha, write
from phase11_labels import read
from phase12_run import inputs
from study import invoke, schema_checker


def checks(root, exe, tmp):
    _, labels = inputs(root)
    verifier = read(HERE / "phase12-freeze.json")["binary"]
    require(sha(exe) == verifier, "Candidate mismatch")
    validator = schema_checker(root)
    cases = {r["file"]:r for r in labels["cases"]}
    counts = Counter()
    for row in cases.values():
        if row["mode"] != "enriched":
            continue
        files = [root / "cache" / (row[k]+".json") for k in ("left", "right")]
        path = root / "controls" / row["file"]
        clean = path.with_name(path.name.replace("_enriched.json", "_clean.json"))
        require(sha(path) == row["sha256"] and sha(clean) == cases[clean.name]["sha256"], path.name)
        base = read(path)
        i = ROLES.index(row["truth"][0][0])
        ref = row["roots"][i]
        def locate(doc):
            return next(n for n in [doc["metadata"]["component"], *doc["components"]] if n["bom-ref"] == ref)
        version_only = read(clean)
        locate(version_only)["version"] = locate(base)["version"]

        competition = deepcopy(base)
        extra = dict(locate(competition), version="2.0.0")
        extra["bom-ref"] = "alternate-root"
        competition["components"].append(extra)
        # The same name with no original descendant is insufficient even
        # when it has a link to a real package in the peer module.
        unrelated = deepcopy(base)
        links = next(n for n in unrelated["dependencies"] if n["ref"] == ref)
        prior = next(n for n in version_only["dependencies"] if n["ref"] == ref)
        links["dependsOn"] = sorted(set(links["dependsOn"]) - set(prior["dependsOn"]))
        require(len(links["dependsOn"]) == 1, "Expected a single newly added link")
        for mode, doc in [("version_only", version_only), ("competing", competition), ("unrelated", unrelated)]:
            require(validator.is_valid(doc), "Invalid guard " + mode)
            write(tmp, doc)
            code, report, err = invoke(exe, "verify", *files, tmp)
            require(code in (0, 1), err)
            require(not any(f["code"] in ("SG008", "SG009") for f in report["findings"]), mode)
            m = next(m for m in report["modules"] if m["document"] == ROLES[i])
            p = m.get("provenance")
            require(not m["merged_root"], "Unexpected build assignment")
            if mode == "version_only":
                require(p and p["version_support"] and p["merged_anchor"]["bom_ref"] == ref, mode)
            else:
                require(not p, "Unjustified root inference")
            counts[mode] += 1
    require(list(counts.values()) == [45, 45, 45], "Guard count")
    return dict(binary=verifier, passed=dict(counts))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("workspace", type=Path)
    ap.add_argument("binary", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    with TemporaryDirectory() as tmp:
        result = checks(args.workspace, args.binary.resolve(), Path(tmp) / "guard.json")
    path = HERE / "phase12-guards.json"
    if args.check:
        require(read(path) == result, "Guard replay differs")
    else:
        write(path, result)
    print(result)
