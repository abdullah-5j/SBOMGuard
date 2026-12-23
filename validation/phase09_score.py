"""Capture the unchanged verifier's evidence against unedited merger output."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import gzip
import json
from pathlib import Path

from phase09_run import PLAN, MODES, require, sha, write
from study import invoke, schema_checker


def main():
    ap = argparse.ArgumentParser()
    for key in ("cache", "schemas", "verifier", "runs", "reports"):
        ap.add_argument(key, type=Path)
    args = ap.parse_args()
    checker = schema_checker(args.schemas)
    info = json.loads((args.runs / "inputs.json").read_bytes())
    require(sha(args.verifier) == info["verifier"], "Verifier changed")
    for name, digest in info["hashes"].items():
        require(sha(args.cache / (name + ".json")) == digest, "Input changed")
    jobs = json.loads((args.runs / "runs.json").read_bytes())
    require([(r["left"], r["right"], r["mode"]) for r in jobs] ==
            [(x, y, m) for a, b in PLAN["pairs"] for x, y in ((a, b), (b, a)) for m in MODES], "Job mismatch")
    args.reports.mkdir(exist_ok=False, parents=True)

    def check(row):
        path = args.runs / row["file"]
        if row["merger_exit"] or not path.is_file():
            return dict(row, verdict="MergerError")
        row["sha256"] = sha(path)
        doc = json.loads(path.read_bytes())
        row["schema_valid"] = checker.is_valid(doc)
        files = [args.cache / (row[k] + ".json") for k in ("left", "right")]
        code, report, err = invoke(args.verifier.resolve(), "verify", *files, path)
        require(sha(path) == row["sha256"], "Output changed during verification")
        if code == 2:
            return dict(row, verdict="InputError", error=err)
        require(report["exit_code"] == code and report["report_version"] == 3, "CLI contract")
        with gzip.open(args.reports / (path.name + ".gz"), "wt", encoding="utf8", compresslevel=2) as fh:
            json.dump(report["findings"], fh)
        c = report["coverage"]
        require(c["checked"] + len(report["skipped_links"]) == c["total"], "Coverage mismatch")
        return dict(row, verdict=report["verdict"], codes=dict(Counter(f["code"] for f in report["findings"])),
                    checked=c["checked"], total=c["total"], coverage=c["status"],
                    modules_checked=sum(m["skipped_reason"] is None for m in report["modules"]))

    with ThreadPoolExecutor(4) as pool:
        rows = list(pool.map(check, jobs))
    write(args.reports / "scores.json", dict(**info, results=rows))
    for mode in MODES:
        subset = [r for r in rows if r["mode"] == mode]
        print(mode, Counter(r["verdict"] for r in subset), sum((Counter(r.get("codes")) for r in subset), Counter()))


if __name__ == "__main__":
    main()
