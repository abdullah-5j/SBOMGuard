"""Separate backwards check using the earlier 245 controls and archived RC5 reports."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from phase09_run import HERE, require, sha, write
from phase11_labels import read, cohort
from phase11_run import case_path
from phase12_run import unpack
from phase13_run import body
from study import invoke


def regression(root, reports, candidate):
    cohort(root)
    baseline = read(reports/"index.json")
    require(sha(root/"labels.json") == baseline["labels"] == read(HERE/"phase11-lock.json")["labels"]
            and baseline["rc5"] == read(HERE/"phase13-freeze.json")["binary"]
            and sha(candidate) == read(HERE/"phase13-candidate.json")["binary"], "Different study")
    rows = [r for r in read(root/"labels.json")["cases"] if "merger_exit" not in r]

    def check(r):
        path = case_path(root,r)
        report = reports/(r["file"]+".gz")
        require(sha(path) == r["sha256"] and sha(report) == baseline["reports"][r["file"]], r["file"])
        old = unpack(report)
        files = [root/"cache"/(r[k]+".json") for k in ("left","right")] + [path]
        code, new, error = invoke(candidate,"verify",*files,"--strict=graph")
        require(code in (0,1),error)
        a,b = body(old["report"]),body(new)
        for result in [a,b]:
            result["documents"] = {k:Path(p).name for k,p in result["documents"].items()}
        require(a == b, "Evidence changed " + r["file"])
        return dict(file=r["file"],clean=r["mode"]=="clean",strict=old["strict"],graph=code)

    with ThreadPoolExecutor(3) as pool:
        results = list(pool.map(check, rows))
    return {key:dict(cases=len(group), strict=sum(r["strict"] for r in group),
                     graph=sum(r["graph"] for r in group))
            for key,group in [("clean",[r for r in results if r["clean"]]),
                              ("changed",[r for r in results if not r["clean"]])]}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    for arg in ("workspace","reports","candidate"):
        ap.add_argument(arg,type=Path)
    args = ap.parse_args()
    stats = regression(args.workspace.resolve(),args.reports.resolve(),args.candidate.resolve())
    print(stats)
    write(HERE/"phase13-regression.json",stats)
