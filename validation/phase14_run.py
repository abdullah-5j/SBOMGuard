"""Replay frozen Phase 13 outputs with RC6 graph and four RC7 policies."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import gzip
import json
from pathlib import Path

from phase09_run import HERE, sha, require, write
from phase11_labels import read
from phase11_run import case_path
from phase13_run import locked, invoke, body


def compare(old, new, files):
    flags = [None, "--strict", "--strict=graph", "--strict=assembly"]
    checks = [invoke(old, files, "--strict=graph")] + [invoke(new, files, flag) for flag in flags]
    codes = [r[0] for r in checks]
    require(all(n in (0, 1) for n in codes), "Invocation failed " + str(files[-1]))
    previous, base, strict, graph, assembly = [json.loads(r[1]) for r in checks]
    require(body(base) == body(strict) == body(graph) == body(assembly), "Policy evidence drift")
    for report, code in zip([previous, base, strict, graph, assembly], codes):
        require(report["exit_code"] == code and report["report_version"] == 4, "Report mismatch")
    for report, policy in [(previous, "strict_graph"), (graph, "strict_graph"), (assembly, "strict_assembly")]:
        decision = report["decision"]
        require(decision["policy"] == policy and decision["exit_code"] == report["exit_code"], "Policy mismatch")
    return dict(default=codes[1], strict=codes[2], graph=codes[3], assembly=codes[4],
                reason=graph["decision"]["reason"], assembly_reason=assembly["decision"]["reason"],
                report=base, prior_graph=codes[0], same_mappings=previous["mappings"] == base["mappings"],
                prior_body=body(previous))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ["workspace", "rc6", "rc7", "reports"]:
        ap.add_argument(name, type=Path)
    ap.add_argument("--jobs", type=int, default=6)
    args = ap.parse_args()
    root, old, new, dest = [x.resolve() for x in (args.workspace, args.rc6, args.rc7, args.reports)]
    c, labels = locked(root)
    hashes = [read(HERE / ("phase" + str(n) + "-candidate.json"))["binary"] for n in (13, 14)]
    require([sha(old), sha(new)] == hashes, "Binary mismatch")
    dest.mkdir(parents=True, exist_ok=False)

    def run(row):
        raw = case_path(root, row)
        require(sha(raw) == row["sha256"], row["file"])
        sources = [root / "cache" / (row[k]+".json") for k in ("left", "right")]
        record = compare(old, new, [*sources, raw])
        require(sha(raw) == row["sha256"], "Output modified")
        p = dest / (row["file"] + ".gz")
        p.write_bytes(gzip.compress(json.dumps(record, separators=(",", ":")).encode(), compresslevel=2, mtime=0))
        return row["file"], sha(p), record["same_mappings"]

    cases = [r for r in labels["cases"] if r["scope"] != "merger_error"]
    index = {}
    with ThreadPoolExecutor(args.jobs) as pool:
        for name, digest, same in pool.map(run, cases):
            index[name] = digest
            if len(index) % 50 == 0 or not same:
                print(len(index), name, same, flush=True)
    require([sha(old), sha(new)] == hashes and (c, labels) == locked(root), "Replay drift")
    write(dest / "index.json", dict(binaries=hashes, labels=sha(root / "labels.json"), reports=index))
    print("Paired cases", len(index), "CLI executions", 5*len(index))


if __name__ == "__main__":
    main()
