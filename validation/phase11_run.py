"""Run the pinned executable in both policies. Write full default reports for offline scoring."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import gzip
import json
from pathlib import Path
import subprocess

from phase09_run import HERE, require, sha, write
from phase11_labels import cohort, read
from study import invoke


def frozen(root, binary):
    cohort(root)
    freeze = read(HERE / "phase11-freeze.json")
    require(sha(binary) == freeze["binary"], "Frozen executable mismatch")
    for file, digest in freeze["files"].items():
        require(sha(HERE.parent / file) == digest, "Changed RC4 file " + file)
    labels = read(root / "labels.json")
    require(sha(root / "cohort.json") == labels["cohort"], "Different inputs")
    require(sha(root / "runs/runs.json") == labels["runs"], "Different merger manifest")
    require(read(root / "runs/tools.json") == labels["tools"], "Different merger tools")
    return labels


def case_path(root, row):
    return root / ("runs" if "merger_exit" in row else "controls") / row["file"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("workspace", type=Path)
    ap.add_argument("binary", type=Path)
    ap.add_argument("--jobs", type=int, default=5)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    root, exe = args.workspace.resolve(), args.binary.resolve()
    labels = frozen(root, exe)
    lock = read(HERE / "phase11-lock.json")
    require(sha(root / "labels.json") == lock["labels"] and labels["cohort"] == lock["cohort"],
            "Unpinned labels or inputs")
    dest = root / "reports"
    dest.mkdir(exist_ok=args.check)
    def run(row):
        path = case_path(root, row)
        require(sha(path) == row["sha256"], row["file"])
        inputs = [root / "cache" / (row[k] + ".json") for k in ("left", "right")]
        results = []
        for flags in [[], ["--strict"]]:
            try:
                status, rep, err = invoke(exe, "verify", *inputs, path, *flags)
            except (subprocess.TimeoutExpired, ValueError, RuntimeError) as e:
                status, rep, err = None, {}, type(e).__name__
            if status in (0, 1):
                require(rep["exit_code"] == status and rep["report_version"] == 4, "Bad report")
            results.append((status, rep, err))
        (code, rep, error), (strict, second, strict_error) = results
        if code in (0, 1) and strict in (0, 1):
            require(rep["findings"] == second["findings"] and rep["verdict"] == second["verdict"],
                    "Policy changed findings")
        require(sha(path) == row["sha256"], "Output changed")
        body = json.dumps(dict(default=code, strict=strict, report=rep, error=error,
                               strict_error=strict_error), separators=(",", ":")).encode()
        file = dest / (row["file"] + ".gz")
        if args.check:
            saved = json.loads(gzip.decompress(file.read_bytes()))
            current = json.loads(body)
            # Absolute CLI input paths change when the evidence archive is relocated.
            # Validate their role and filenames before comparing the rest verbatim.
            for entry in (saved, current):
                documents = entry["report"].get("documents")
                if documents is not None:
                    for role, doc in zip(("source_a", "source_b", "merged"), [*inputs, path]):
                        require(Path(documents[role]).name == doc.name, "Unexpected input role")
                        documents[role] = doc.name
            require(saved == current, "Replay differs " + row["file"])
        else:
            file.write_bytes(gzip.compress(body, compresslevel=2, mtime=0))
        return row["file"], sha(file)

    with ThreadPoolExecutor(args.jobs) as pool:
        hashes = {}
        for name, digest in pool.map(run, [r for r in labels["cases"] if r["scope"] != "merger_error"]):
            hashes[name] = digest
            if len(hashes) % 100 == 0:
                print(len(hashes), flush=True)
    require(labels == frozen(root, exe), "Labels changed")
    if args.check:
        require(read(dest / "index.json") == hashes, "Report hashes differ")
    else:
        write(dest / "index.json", hashes)
    print("Verified", len(hashes), "outputs in both policies")


if __name__ == "__main__":
    main()
