"""Recount the published Phase 23 case ledger without rerunning the verifier."""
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
    stats = json.loads((folder / "phase23-results.json").read_bytes())
    ledger = (folder / "phase23-cases.csv").read_bytes()
    sources = (folder / "phase23-sources.json").read_bytes()
    for name, raw in (("ledger", ledger), ("sources", sources)):
        require(hashlib.sha256(raw).hexdigest() == stats["sha256"][name], name)
    inputs = json.loads(sources)["inputs"]
    rows = list(csv.DictReader(ledger.decode().splitlines()))
    require(len(rows) == len({r["file"] for r in rows}) == 5700, "case count")
    for key in ("repo_id", "id", "hash"):
        require(len({r[key] for r in inputs}) == len(inputs) == 250, key)
    require(len({x for r in inputs for x in r["fingerprints"]}) == 500, "source hashes")
    eco = {r["id"]: r["ecosystem"] for r in inputs}
    pairs = {(r["left"], r["right"]) for r in rows}
    require(len(pairs) == 300 and {k for pair in pairs for k in pair} == set(eco), "coverage")
    require(all(eco[a] != eco[b] for a, b in pairs), "cross-ecosystem pairs")
    modes = Counter(r["mode"] for r in rows)
    expected = {"clean": 1, "wrapper": 1, "duplicate": 1, "loss": 2,
                "removal": 2, "gain": 3, "combined": 3}
    expected.update({f"{tool}-{mode}": 1 for tool in ("cdx", "asm", "ev")
                     for mode in ("flat", "hier")})
    require(modes == Counter({m: 300 * n for m, n in expected.items()}), "mode counts")
    by_pair = {pair: Counter() for pair in pairs}
    for r in rows:
        by_pair[r["left"], r["right"]][r["mode"]] += 1
    require(all(c == expected for c in by_pair.values()), "pair allocation")
    for mode in modes:
        cases = [r for r in rows if r["mode"] == mode]
        group = stats["modes"][mode]
        totals = Counter()
        for row in cases:
            for key in ("tp", "fp", "fn", "default", "strict", "graph", "assembly",
                        "assignments", "wrong", "wrong_roots", "real_checkable", "real_conflicts"):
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
    print("Checked 250 inputs, 300 pairs and 5,700 cases.")


if __name__ == "__main__":
    audit()

