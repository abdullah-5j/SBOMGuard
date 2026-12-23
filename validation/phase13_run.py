"""Run both frozen CLIs and compare policy outputs on the same held-out documents."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import gzip
import json
from pathlib import Path
import subprocess

from phase09_run import HERE, sha, require, write
from phase11_labels import read
from phase11_run import case_path
from phase13_labels import cohort


def locked(root):
    c = cohort(root)
    lock = read(HERE / "phase13-lock.json")
    for path, digest in lock.items():
        require(sha(HERE / path) == digest, "Changed file " + path)
    labels = read(root / "labels.json")
    require(sha(root / "labels.json") == lock["phase13-labels.json"] and
            sha(root / "cohort.json") == labels["cohort"] == lock["phase13-sources.json"]
            and sha(root / "runs/runs.json") == labels["runs"], "Changed cohort")
    return c, labels


def invoke(exe, paths, flag=None):
    cmd = [exe, "verify", *paths, "--json"]
    if flag:
        cmd.append(flag)
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=100)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return None, b"", b"timeout"


def body(report):
    return {k:v for k,v in report.items() if k not in ("strict", "decision", "exit_code")}


def compare(old, new, files):
    checks = []
    for flag in (None, "--strict"):
        first = invoke(old, files, flag)
        second = invoke(new, files, flag)
        require(first == second, "Candidate changed baseline output " + str(files[-1]))
        checks.append(first)
    checks.append(invoke(new, files, "--strict=graph"))
    codes = [x[0] for x in checks]
    if any(n not in (0,1) for n in codes):
        require(len(set(codes)) == 1, "Different invocation errors")
        return dict(default=codes[0], strict=codes[1], graph=codes[2], report={},
                    error=checks[0][2].decode(errors="replace")[:300])
    reports = [json.loads(x[1]) for x in checks]
    base, strict, graph = reports
    require(all(r["exit_code"] == k and r["report_version"] == 4 for r,k in zip(reports,codes)),
            "Wrong exit code")
    require(body(base) == body(strict) == body(graph), "Evidence changed by policy")
    require(graph["decision"]["exit_code"] == codes[2] and graph["decision"]["policy"] == "strict_graph",
            "Missing graph decision")
    return dict(default=codes[0], strict=codes[1], graph=codes[2], report=base,
                reason=graph["decision"]["reason"])


def main():
    ap = argparse.ArgumentParser()
    for name in ["workspace", "rc5", "rc6", "reports"]:
        ap.add_argument(name, type=Path)
    ap.add_argument("--jobs", type=int, default=6)
    args = ap.parse_args()
    root, old, new, dest = [x.resolve() for x in (args.workspace,args.rc5,args.rc6,args.reports)]
    c, labels = locked(root)
    hashes = [read(HERE / ("phase13-" + name + ".json"))["binary"] for name in ("freeze", "candidate")]
    require([sha(old),sha(new)] == hashes, "Binary mismatch")
    dest.mkdir(parents=True, exist_ok=False)

    def run(row):
        raw = case_path(root, row)
        require(sha(raw) == row["sha256"], row["file"])
        sources = [root / "cache" / (row[k]+".json") for k in ("left","right")]
        record = compare(old,new,[*sources,raw])
        require(sha(raw) == row["sha256"], "Output modified")
        p = dest / (row["file"] + ".gz")
        p.write_bytes(gzip.compress(json.dumps(record,separators=(",",":")).encode(),compresslevel=2,mtime=0))
        return row["file"], sha(p), record["default"]

    cases = [r for r in labels["cases"] if r["scope"] != "merger_error"]
    index = {}
    with ThreadPoolExecutor(args.jobs) as pool:
        for name, digest, code in pool.map(run, cases):
            index[name] = digest
            if len(index) % 50 == 0 or code not in (0,1):
                print(len(index), name, code, flush=True)
    require([sha(old),sha(new)] == hashes and (c,labels) == locked(root), "Replay drift")
    write(dest / "index.json", dict(binaries=hashes,labels=sha(root / "labels.json"),reports=index))
    print("Paired cases",len(index),"CLI executions",5*len(index))


if __name__ == "__main__":
    main()
