"""Audit exit changes and score saved evidence against frozen labels."""
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

from phase09_audit import package
from phase21_score import alerts, expected, read_lines


def load(path):
    return json.loads(path.read_bytes())


def reference(study):
    for old, raw in zip(read_lines(study / "candidate.jsonl"),
                        read_lines(study / "truth.jsonl"), strict=True):
        yield old["key"], old["result"], expected(raw[2])
    for job, result in zip(load(study / "targeted.json"),
                           load(study / "targeted-candidate.json"), strict=True):
        yield None, result, expected(job[2])


def score(study, folder):
    labels = load(Path(__file__).with_name("phase15-labels.json"))
    cases = {row["file"]: row for row in labels["cases"]}
    totals, path_scores, declarations = Counter(), Counter(), Counter()
    changes, modes = defaultdict(Counter), defaultdict(Counter)
    ledger = []
    for old, new, (key, prior, truth) in zip(read_lines(folder / "base.jsonl"),
                                            read_lines(folder / "next.jsonl"),
                                            reference(study), strict=True):
        group, label = new["group"], new["label"]
        assert all(old[k] == new[k] for k in ("group", "label", "key"))
        assert key is None or key == new["key"]
        a, b = old["result"], new["result"]
        assert all(a[k] == v for k, v in prior.items()), (group, label, "baseline drift")
        assert all(a[k] == b[k] for k in a if k not in ("policies", "reasons")), (group, label)
        assert alerts(b) == truth, (group, label, "declarations")
        for k, n in truth.items():
            declarations[k[0]] += n
        assert a["policies"][:2] == b["policies"][:2]
        totals["cases"] += 1
        mode = ""
        if group == "15":
            case = cases.pop(label)
            assert new["key"].split(":")[-1] == case["sha256"]
            mode = case["mode"]
            want = Counter((role, code, package(labels["purls"][i]))
                           for role, code, i in case["truth"])
            got = Counter((role, code, package(url)) for role, code, url in b["paths"])
            path_scores.update({"tp": (got & want).total(), "fp": (got - want).total(),
                                "fn": (want - got).total(), "negative": int(not want)})
            assert want == got, (label, want - got, got - want)
            modes[mode].update({"cases": 1, "before": a["policies"][2], "after": b["policies"][2]})
            if mode not in ("clean", "wrapper"):
                assert b["policies"][2:] == [1, 1], label
        if group in ("14-guards", "21"):
            assert b["policies"][2:] == [1, 1]
        for i, policy in enumerate(("default", "strict", "graph", "assembly")):
            x, y = a["policies"][i], b["policies"][i]
            totals[policy + "_before"] += x
            totals[policy + "_after"] += y
            assert x >= y
            if x != y:
                assert all(c == "SG007" for c, _ in b["findings"])
                changes[group][policy] += 1
        ledger.append([group, label, mode, new["key"], b["verdict"],
                       *("".join(map(str, r["policies"])) for r in (a, b)),
                       b["evidence"], len(b["paths"]), b["reasons"][2], b["reasons"][3]])
    assert not cases and path_scores["tp"] == 11883
    with (folder / "decisions.csv").open("w", newline="", encoding="utf8") as out:
        writer = csv.writer(out)
        writer.writerow(["group", "label", "mode", "sha256_triple", "verdict", "rc8", "rc9",
                         "evidence", "paths", "graph_reason", "assembly_reason"])
        writer.writerows(ledger)
    result = dict(totals=totals, changes=changes, phase15=modes, paths=path_scores,
                  declarations=declarations)
    (folder / "summary.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    score(*map(Path, sys.argv[1:]))

