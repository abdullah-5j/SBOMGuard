"""Paired RC4 / RC5 CLI replay on the frozen Phase 11 files."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import gzip
import json
from pathlib import Path
import subprocess

from phase09_run import HERE, require, sha, write
from phase11_labels import cohort, read
from phase11_run import case_path
from study import invoke


def inputs(root):
    c = cohort(root)
    lock = read(HERE / "phase11-lock.json")
    for key, path in [("labels", root / "labels.json"), ("cohort", root / "cohort.json"),
                      ("reader", HERE / "phase09_audit.py"), ("labeler", HERE / "phase11_labels.py")]:
        require(sha(path) == lock[key], "Changed " + key)
    labels = read(root / "labels.json")
    require(sha(root / "runs/runs.json") == labels["runs"] and len(labels["cases"]) == 945,
            "Different runs")
    return c, labels


def run(exe, files):
    status, rep, error = invoke(exe, "verify", *files)
    strict, other, detail = invoke(exe, "verify", *files, "--strict")
    require(status in (0, 1) and strict in (0, 1), error or detail or "Verifier failed")
    require(rep["report_version"] == 4 and rep["exit_code"] == status and other["exit_code"] == strict,
            "Invalid report")
    require(rep["findings"] == other["findings"] and rep["verdict"] == other["verdict"]
            and rep["mappings"] == other["mappings"], "Strict findings differ")
    return dict(default=status, strict=strict, report=rep, error=error, strict_error=detail)


def unpack(path):
    return json.loads(gzip.decompress(path.read_bytes()))


def main():
    parser = argparse.ArgumentParser()
    for key in ("workspace", "rc4", "rc5", "output"):
        parser.add_argument(key, type=Path)
    parser.add_argument("--jobs", type=int, default=5)
    args = parser.parse_args()
    root, old, new, dest = [p.resolve() for p in (args.workspace, args.rc4, args.rc5, args.output)]
    c, labels = inputs(root)
    manifest = read(HERE / "phase12-freeze.json")
    require(sha(old) == read(HERE / "phase11-freeze.json")["binary"], "RC4 mismatch")
    require(sha(new) == manifest["binary"], "RC5 mismatch")
    for key, exe in [("rc.4", old), ("rc.5", new)]:
        require(subprocess.check_output([exe, "--version"], text=True).strip() ==
                "sbomguard 0.1.0-" + key, "Wrong version")
    hashes = read(root / "reports/index.json")
    dest.mkdir(parents=True, exist_ok=False)

    def replay(row):
        name = row["file"]
        path = case_path(root, row)
        require(sha(path) == row["sha256"], name)
        files = [root / "cache" / (row[k] + ".json") for k in ("left", "right")] + [path]
        archived = root / "reports" / (name + ".gz")
        require(sha(archived) == hashes[name], "RC4 archive changed")
        previous = unpack(archived)
        baseline = run(old, files)
        for record in (previous, baseline):
            docs = record["report"]["documents"]
            for role, file in zip(("source_a", "source_b", "merged"), files):
                require(Path(docs[role]).name == file.name, "File role mismatch")
                docs[role] = file.name
        require(baseline == previous, "RC4 replay mismatch " + name)
        candidate = run(new, files)
        require(sha(path) == row["sha256"], "Modified " + name)
        output = dest / (name + ".gz")
        output.write_bytes(gzip.compress(json.dumps(candidate, separators=(",", ":")).encode(),
                                        compresslevel=2, mtime=0))
        return name, sha(output)

    with ThreadPoolExecutor(args.jobs) as pool:
        results = {}
        for name, digest in pool.map(replay, labels["cases"]):
            results[name] = digest
            if len(results) % 100 == 0:
                print(len(results), "paired cases", flush=True)
    require((c, labels) == inputs(root), "Inputs changed")
    require(sha(new) == manifest["binary"] and sha(old) == read(HERE / "phase11-freeze.json")["binary"],
            "Changed executable")
    write(dest / "index.json", dict(rc4=sha(old), rc5=sha(new), labels=sha(root / "labels.json"),
                                   reports=results))
    print(len(results), "paired cases, both policies")


if __name__ == "__main__":
    main()
