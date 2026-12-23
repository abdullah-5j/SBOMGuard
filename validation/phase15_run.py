"""Run the locked RC7 against every pre-labeled intervention."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import gzip
import json
from pathlib import Path
from time import perf_counter

from phase09_run import HERE, sha, write, require
from phase11_labels import read
from phase13_run import body, invoke
from phase15_labels import cohort, LOCKED


def locked(root):
    lock = read(HERE/"phase15-lock.json")
    require({p:sha(HERE/p) for p in LOCKED} == lock, "Changed protocol")
    require(sha(root/"labels.json") == lock["phase15-labels.json"] and
            sha(root/"cohort.json") == lock["phase15-sources.json"], "Changed cohort or labels")
    labels = read(root/"labels.json")
    require(labels["cohort"] == sha(root/"cohort.json"), "Wrong cohort")
    return cohort(root), labels, read(HERE/"phase15-freeze.json")["binary"]


def run_case(exe, files):
    reports, times, errors = [], [], []
    for policy in ["graph", "assembly"]:
        start = perf_counter()
        code, out, err = invoke(exe, files, "--strict="+policy)
        times.append(round(1000*(perf_counter()-start), 3))
        if code not in (0, 1):
            errors.append(dict(policy=policy, code=code, message=err.decode(errors="replace")[:250]))
            continue
        r = json.loads(out)
        require(r["exit_code"] == code == r["decision"]["exit_code"] and
                r["decision"]["policy"] == "strict_"+policy and r["report_version"] == 4, "Decision")
        reports.append(r)
    if errors:
        return dict(errors=errors, elapsed_ms=times)
    graph, assembly = reports
    require(body(graph) == body(assembly), "Policy changed evidence")
    return dict(report=graph, assembly=assembly["exit_code"], graph=graph["exit_code"],
                assembly_reason=assembly["decision"]["reason"], elapsed_ms=times,
                default=int(graph["verdict"] == "Inconsistent"), strict=int(graph["verdict"] != "Pass"))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("root", type=Path)
    ap.add_argument("exe", type=Path)
    ap.add_argument("reports", type=Path)
    ap.add_argument("--jobs", type=int, default=5)
    args = ap.parse_args()
    root, exe, dest = args.root.resolve(), args.exe.resolve(), args.reports.resolve()
    c, labels, digest = locked(root)
    require(sha(exe) == digest, "Wrong RC7")
    dest.mkdir(parents=True, exist_ok=False)

    def one(row):
        name = row["file"]
        paths = [root/"cache"/(row[k]+".json") for k in ["left", "right"]] + [root/"controls"/name]
        require(sha(paths[-1]) == row["sha256"], name)
        record = run_case(exe, paths)
        require(sha(paths[-1]) == row["sha256"], name)
        report = dest/(name+".gz")
        report.write_bytes(gzip.compress(json.dumps(record,separators=(",",":")).encode(),compresslevel=1,mtime=0))
        return name, sha(report), bool(record.get("errors"))

    start = perf_counter()
    index = {}
    with ThreadPoolExecutor(args.jobs) as pool:
        for name,h,error in pool.map(one,labels["cases"]):
            index[name] = h
            if len(index)%130 == 0 or error:
                print(len(index), name, "invocation error" if error else "complete", flush=True)
    seconds = round(perf_counter()-start, 3)
    require((c,labels,digest) == locked(root) and sha(exe) == digest, "Replay drift")
    write(dest/"index.json", dict(labels=sha(root/"labels.json"), binary=digest, jobs=args.jobs,
                                   reports=index, elapsed_seconds=seconds))
    print("Completed",len(index)*2,"invocations in",seconds,"seconds")


if __name__ == "__main__":
    main()
