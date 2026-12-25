"""Compare the two replay streams to raw declaration labels, case by case."""
import csv
import json
from collections import Counter
from pathlib import Path
from phase21_oracle import observed

CODES = ("SG010", "SG011", "SG012")


def read_lines(path):
    with path.open(encoding="utf8") as f:
        for line in f:
            yield json.loads(line)


def alerts(row):
    return Counter(observed(d) for d in row.get("structural", [])
                   if d["finding"]["kind"] != "provides_changed")


def expected(raw):
    return Counter((*item[:4], tuple(item[4])) for item in raw)


def evaluate(actual, truth, counts):
    for kind, data in (("tp", actual & truth), ("fp", actual - truth), ("fn", truth - actual)):
        for item, n in data.items():
            counts[item[0] + "_" + kind] += n


def verdict(r):
    return r.get("verdict", "InputError")


def history(folder):
    stats, unique, series = Counter(), set(), Counter()
    scores = Counter({c + "_" + k: 0 for c in CODES for k in ("tp", "fp", "fn")})
    ledger = []
    streams = [read_lines(folder / (key + ".jsonl")) for key in ("baseline", "candidate", "truth")]
    for old, new, labels in zip(*streams, strict=True):
        group, label, digest = new["group"], new["label"], new["key"]
        assert (old["group"], old["label"], old["key"]) == (group, label, digest)
        series[group] += 1
        a, b = old["result"], new["result"]
        issues = alerts(b)
        assert not alerts(a)
        source_a, source_b, merged = labels
        truth = expected(merged)
        evaluate(issues, truth, scores)
        stats["source_issues"] += bool(source_a or source_b)
        stats["baseline_errors"] += "error" in a
        stats["candidate_errors"] += "error" in b
        stats["flags"] += bool(issues)
        stats["positive"] += bool(truth)
        stats["negative"] += not truth
        stats["different_verdict"] += verdict(a) != verdict(b)
        stats["evidence_delta"] += a.get("evidence") != b.get("evidence") and "error" not in a
        stats["newly_scored"] += "error" in a and "error" not in b
        stats["legacy_id_overlap"] += bool(issues) and ["SG001", None] in b.get("findings", [])
        if digest not in unique:
            stats["unique_positive"] += bool(truth)
            unique.add(digest)
        record = dict(group=group, case=label, baseline=verdict(a), candidate=verdict(b),
                      graph_evidence_same=a.get("evidence") == b.get("evidence"),
                      expected=sum(truth.values()), extra=sum((issues-truth).values()),
                      missed=sum((truth-issues).values()), key=digest)
        for code in CODES:
            record[code] = sum(n for k, n in issues.items() if k[0] == code)
        for name, report in (("before", a), ("after", b)):
            record[name] = "".join(map(str, report.get("policies", [])))
        ledger.append(record)
    with (folder / "history.csv").open("w", newline="", encoding="utf8") as out:
        writer = csv.DictWriter(out, fieldnames=list(ledger[0]))
        writer.writeheader()
        writer.writerows(ledger)
    return dict(total=len(ledger), distinct_triples=len(unique), series=series, scores=scores, **stats)


def targeted(folder):
    jobs, old, new = [json.loads((folder / (f + ".json")).read_bytes())
                      for f in ("targeted", "targeted-baseline", "targeted-candidate")]
    counts = Counter({c + "_" + k: 0 for c in CODES for k in ("tp", "fp", "fn")})
    cases = []
    for (pair, mode, truth, _), a, b in zip(jobs, old, new, strict=True):
        assert not alerts(a)
        actual, correct = alerts(b), expected(truth)
        evaluate(actual, correct, counts)
        counts["baseline_input_errors"] += "error" in a
        counts["candidate_input_errors"] += "error" in b
        counts["controls" if not truth else "positive"] += 1
        cases.append(dict(pair=pair, mode=mode, baseline=verdict(a), candidate=verdict(b),
                          expected=truth[0][0] if truth else "", observed=",".join(k[0] for k in actual),
                          exact=actual == correct))
    with (folder / "targeted.csv").open("w", newline="", encoding="utf8") as out:
        writer = csv.DictWriter(out, fieldnames=list(cases[0]))
        writer.writeheader()
        writer.writerows(cases)
    return dict(total=len(cases), exact=sum(x["exact"] for x in cases), **counts)


if __name__ == "__main__":
    import sys
    folder = Path(sys.argv[1])
    result = dict(history=history(folder), targeted=targeted(folder))
    (folder / "summary.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf8")
    print(json.dumps(result, indent=2))
