"""Offline recount of the paired policy ledger. Requires only Python 3.11+."""
from collections import Counter
from pathlib import Path
import csv
import hashlib
import json

HERE = Path(__file__).resolve().parent
POLICIES = ("default", "strict", "graph", "assembly")


def require(condition, why):
    if not condition:
        raise ValueError(why)


def audit():
    saved = json.loads((HERE / "phase24-results.json").read_bytes())
    ledger = (HERE / "phase24-cases.csv").read_bytes()
    require(hashlib.sha256(ledger).hexdigest() == saved["ledger_sha256"], "Ledger digest")
    cases = list(csv.DictReader(ledger.decode().splitlines()))
    require(len(cases) == len({r["sha256_triple"] for r in cases}) == 20066, "Input count")
    require([int(r["index"]) for r in cases] == list(range(20066)), "Case order")
    totals, phases, events = Counter(), Counter(), Counter()
    restored = {r["file"]: r["restored"] for r in saved["restored"]}
    prior = {r["file"]: r for r in csv.DictReader(
        (HERE / "phase23-cases.csv").read_text(encoding="utf8").splitlines())}
    for row in cases:
        a, b = row["rc9"], row["rc10"]
        require(len(a) == len(b) == 4 and set(a + b) <= {"0", "1"}, "Invalid policy vector")
        require(a[:2] == b[:2] and all(x >= y for x, y in zip(a, b)), "Unexpected policy change")
        for i, key in enumerate(POLICIES):
            totals[key + "_rc9"] += int(a[i])
            totals[key + "_rc10"] += int(b[i])
        if a != b:
            require(row["verdict"] == "Review" and int(row["rc10_events"]) == 0, row["case"])
            phases[row["phase"]] += 1
        totals["equal_reports"] += int(row["same_report"])
        require((row["same_report"] == "0") == (row["case"] in restored and row["phase"] == "23"),
                "Unaccounted report change")
        if row["phase"] == "23":
            old = prior.pop(row["case"])
            require(a == "".join(old[p] for p in POLICIES), "Baseline decision drift")
            require(int(row["rc10_events"]) == int(old["tp"]) + int(old["fn"]), row["case"])
            require(restored.get(row["case"], 0) == int(old["fn"]), "Restored event count")
            bucket = "mergers" if "-" in row["mode"] else "mutations"
            events[bucket] += int(row["rc10_events"])
        if row["phase"] == "15":
            events["phase15"] += int(row["rc10_events"])
        if row["phase"] in ("14-guards", "21"):
            require(b[2:] == "11", "Guard unexpectedly allowed")
    require(not prior and phases == saved["relief_by_phase"], "Policy totals by phase")
    for k, n in totals.items():
        require(n == saved["totals"][k], k)
    for k, n in events.items():
        require(n == saved["groups"][k]["events"], k)
    guards = json.loads((HERE / "phase24-guards.json").read_bytes())
    require(Counter(r[1] for r in guards) == {"missing dependency": 801,
            "extra root dependency": 792, "unequal copies": 18, "invalid support": 6}, "Guard count")
    require(all(row[2][2:] == [1, 1] for row in guards), "Guard failure")
    require({row[0] for row in guards if row[1] == "missing dependency"} ==
            {int(r["index"]) for r in cases if r["rc9"] != r["rc10"]}, "Guard coverage")
    print(len(cases), "paired cases,", totals["equal_reports"], "identical reports")
    for key in POLICIES:
        print(key, "blocks", totals[key + "_rc9"], "->", totals[key + "_rc10"])
    print("Detected path events", dict(events))


if __name__ == "__main__":
    audit()

