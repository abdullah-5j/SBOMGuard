"""Recount the published Phase 25 case ledger without rerunning the verifier."""
import csv
import hashlib
import json
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent


def require(value, message):
    if not value:
        raise ValueError(message)


def audit(folder=HERE):
    stats = json.loads((folder / "phase25-results.json").read_bytes())
    ledger = (folder / "phase25-cases.csv").read_bytes()
    sources = (folder / "phase25-sources.json").read_bytes()
    for name, raw in (("ledger", ledger), ("sources", sources)):
        require(hashlib.sha256(raw).hexdigest() == stats["sha256"][name], name)
    def locked(key, suffix="json"):
        data = (folder / f"phase25-{key}.{suffix}").read_bytes()
        require(hashlib.sha256(data).hexdigest() == stats["sha256"][key], key)
        return json.loads(data) if suffix == "json" else data

    seal = locked("lock")
    freeze = locked("freeze")
    locked("plan", "md")
    require(freeze["protocol"] == stats["sha256"]["plan"], "protocol")
    require(freeze["utc"] < seal["utc"], "freeze order")
    require(seal["labels"] == stats["sha256"]["labels"] and seal["cohort"] == stats["sha256"]["sources"], "lock")
    for path in (folder / "phase25").glob("*.*"):
        if path.suffix in (".py", ".rs"):
            require(hashlib.sha256(path.read_bytes()).hexdigest() ==
                    seal["files"]["Research/Studies/Phase25/" + path.name], path.name)
    labels = locked("labels")
    reports = locked("reports")
    require(stats["parity"]["identical"] == stats["parity"]["compared"] == 2280, "parity count")
    inputs = json.loads(sources)["inputs"]
    rows = list(csv.DictReader(ledger.decode().splitlines()))
    require(len(rows) == len({r["file"] for r in rows}) == 2280, "case count")
    for key in ("repo_id", "id", "hash"):
        require(len({r[key] for r in inputs}) == len(inputs) == 100, key)
    require(len({x for r in inputs for x in r["fingerprints"]}) == 200, "source hashes")
    require(set(reports) == {r["file"] for r in rows}, "report inventory")
    for r, case in zip(rows, labels["cases"], strict=True):
        require(all(str(case[k]) == r[k] for k in ("pair", "left", "right", "file", "mode",
                                                     "scope", "valid")), r["file"])
        require(len(case["truth"]) == int(r["tp"]) + int(r["fn"]), "path labels")
        require(all(0 <= e[2] < len(labels["purls"]) for e in case["truth"]), "PURL index")
    eco = {r["id"]: r["ecosystem"] for r in inputs}
    pairs = {(r["left"], r["right"]) for r in rows}
    require(len(pairs) == 120 and {k for pair in pairs for k in pair} == set(eco), "coverage")
    require(all(eco[a] != eco[b] for a, b in pairs), "cross-ecosystem pairs")
    modes = Counter(r["mode"] for r in rows)
    expected = {"clean": 1, "wrapper": 1, "duplicate": 1, "loss": 2,
                "removal": 2, "gain": 3, "combined": 3}
    expected.update({f"{tool}-{mode}": 1 for tool in ("cdx", "asm", "ev")
                     for mode in ("flat", "hier")})
    require(modes == Counter({m: 120 * n for m, n in expected.items()}), "mode counts")
    by_pair = {pair: Counter() for pair in pairs}
    for r in rows:
        by_pair[r["left"], r["right"]][r["mode"]] += 1
    require(all(c == expected for c in by_pair.values()), "pair allocation")
    require(min(Counter(k for pair in pairs for k in pair).values()) >= 2, "reuse")
    partitions = {m: [r for r in rows if r["mode"] == m] for m in modes}
    partitions["controls"] = [r for r in rows if "-" not in r["mode"]]
    partitions["real"] = [r for r in rows if "-" in r["mode"]]
    partitions["mutations"] = [r for r in partitions["controls"]
                               if r["mode"] not in {"clean", "wrapper", "duplicate"}]
    for mode, cases in partitions.items():
        group = stats["modes"][mode] if mode in modes else stats[mode]
        require(len(cases) == group["scored"] == group["n"], mode)
        require(sum(int(r["tp"]) + int(r["fn"]) > 0 for r in cases) == group["changed"], mode)
        totals = Counter()
        for row in cases:
            for key in ("tp", "fp", "fn", "default", "strict", "graph", "assembly",
                        "assignments", "wrong", "wrong_roots", "real_checkable", "real_conflicts",
                        "root_checks", "occurrences", "real_committed", "cli", "invalid",
                        "struct_tp", "struct_fp", "struct_fn", "disputed_commits", "missing",
                        "missing_hits", "dangling", "duplicates"):
                totals[key] += int(row[key] or 0)
        for key, value in totals.items():
            if key in ("tp", "fp", "fn"):
                recorded = group["events"][key]
            elif key in ("default", "strict", "graph", "assembly"):
                recorded = group[key]["all"]
            else:
                recorded = group[key]
            require(value == recorded, f"{mode} {key}")
        print(mode, len(cases), "path TP/FP/FN", *(totals[k] for k in ("tp", "fp", "fn")),
              "graph blocks", totals["graph"])
    print("Checked 100 inputs, 120 pairs and 2,280 cases.")


if __name__ == "__main__":
    audit()

