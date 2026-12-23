"""Correlate namespace losses and challenge every RC7 assembly exception."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from phase09_audit import Inventory
from phase09_run import HERE, require, sha, write
from phase11_labels import read
from phase11_run import case_path
from phase13_run import locked, invoke


def correlate(root, labels):
    matches = []
    for row in labels["cases"]:
        if "merger_exit" not in row:
            continue
        for role, code, index in row.get("truth", []):
            url = labels["purls"][index]
            if not url.startswith("pkg:npm/expect@"):
                continue
            scoped = url.replace("/expect@", "/%40jest/expect@")
            key = row["left" if role == "source_a" else "right"]
            src = Inventory(root/"cache"/(key+".json"))
            pair = [n for n in src.nodes if n.get("purl") in [scoped, url]]
            require(len(pair) >= 2 and pair[0]["purl"] == scoped and pair[0].get("group") == "@jest"
                    and all(n["purl"] == url and not n.get("group") for n in pair[1:]) and code == "SG009"
                    and all(pair[0][k] == n[k] for n in pair[1:] for k in ["type", "name", "version"]), row["file"])
            path = case_path(root, row)
            require(sha(path) == row["sha256"], row["file"])
            g = Inventory(path)
            require(scoped in g.purls and url not in g.purls, row["file"])
            matches.append(dict(file=row["file"], source=key, plain_occurrences=len(pair)-1, retained=scoped, lost=url, mode=row["mode"]))
    return matches


def challenge(root, exe, labels, cases, temp):
    selected = {r["file"] for r in cases if r["strict"] and not r["assembly"]}
    def test(row):
        path = case_path(root, row)
        require(sha(path) == row["sha256"], row["file"])
        doc = read(path)
        # Preserve IDs and inventory. Remove one declared non-wrapper link.
        wrapper = doc["metadata"]["component"]["bom-ref"]
        edge = next(d for d in doc["dependencies"] if d.get("dependsOn") and d["ref"] != wrapper)
        target = edge["dependsOn"].pop(0)
        changed = temp / row["file"]
        write(changed, doc)
        files = [root/"cache"/(row[k]+".json") for k in ["left", "right"]] + [changed]
        code, raw, _ = invoke(exe, files, "--strict=assembly")
        rep = json.loads(raw)
        require(code == rep["exit_code"] == 1 and rep["decision"]["policy"] == "strict_assembly", row["file"])
        return dict(file=row["file"], removed=[edge["ref"], target], verdict=rep["verdict"], exit=code)
    with ThreadPoolExecutor(5) as pool:
        return list(pool.map(test, [r for r in labels["cases"] if r["file"] in selected]))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("root", type=Path)
    ap.add_argument("rc7", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    _, labels = locked(args.root)
    require(sha(args.rc7) == read(HERE/"phase14-candidate.json")["binary"], "Binary drift")
    matches = correlate(args.root, labels)
    cases = read(HERE/"phase14-cases.json")
    with TemporaryDirectory() as tmp:
        guards = challenge(args.root, args.rc7, labels, cases, Path(tmp))
    print(len(matches), Counter(x["mode"] for x in matches), len({r["source"] for r in matches}))
    print(len(guards), Counter(x["verdict"] for x in guards))
    require(len(matches) == 102 and len(guards) == 252, "Study drift")
    data = dict(matches=matches, challenges=guards)
    target = HERE/"phase14-guards.json"
    if args.check:
        require(read(target) == data, "Challenge drift")
    else:
        write(target, data)


if __name__ == "__main__":
    main()
