"""Run the two Rust replay helpers against historical triples or Phase 15 controls."""
import argparse
import hashlib
import json
import subprocess
from functools import lru_cache
from pathlib import Path

from phase21_cases import generate
from phase21_oracle import declarations
from phase21_score import history, targeted


def run(exe, paths, folder):
    data = "".join(json.dumps([p.as_posix() for p in case]) + "\n" for case in paths)
    proc = subprocess.run([exe.resolve()], cwd=folder, input=data.encode(), check=True,
                          stdout=subprocess.PIPE)
    results = list(map(json.loads, proc.stdout.splitlines()))
    if len(results) != len(paths):
        raise ValueError("Incomplete replay")
    return results


def write(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf8")


def challenge(root, dest, binaries):
    files, cases = [], []
    for row, mode, doc, labels in generate(root):
        if labels != list(declarations(doc)):
            raise ValueError(f"Unexpected declaration in pair {row['pair']} {mode}")
        path = dest / f"{row['pair']}-{mode}.json"
        path.write_text(json.dumps(doc, separators=(",", ":")), encoding="utf8")
        files.append([root / "cache" / (row[k] + ".json") for k in ("left", "right")] + [path])
        cases.append([row["pair"], mode, labels, path.name])
    if len(files) != 2000:
        raise ValueError("Expected ten cases per clean merge")
    write(dest / "targeted.json", cases)
    for version, binary in binaries.items():
        write(dest / f"targeted-{version}.json", run(binary, files, dest))
    return targeted(dest)


def archive(plan, dest, binaries):
    # Use only locally trusted three-file plans. Relative paths start at the plan's directory.
    jobs = json.loads(plan.read_bytes())
    if not jobs or any(len(row[2]) != 3 for row in jobs):
        raise ValueError("Expected [group, case, [left, right, merged]] entries")
    paths = [[Path(p) for p in job[2]] for job in jobs]

    @lru_cache(None)
    def label(path):
        data = (plan.parent / path).read_bytes()
        return hashlib.sha256(data).hexdigest(), list(declarations(json.loads(data)))

    with (dest / "truth.jsonl").open("w", encoding="utf8") as out:
        for case in paths:
            print(json.dumps([label(p)[1] for p in case]), file=out)
    for version, binary in binaries.items():
        reports = run(binary, paths, plan.parent)
        with (dest / f"{version}.jsonl").open("w", encoding="utf8") as out:
            for (group, name, _), case, result in zip(jobs, paths, reports, strict=True):
                key = ":".join(label(p)[0] for p in case)
                print(json.dumps(dict(group=group, label=name, key=key, result=result)), file=out)
    return history(dest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("output", type=Path)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--phase15", type=Path, help="Workspace containing cache/ and controls/")
    inputs.add_argument("--plan", type=Path, help="JSON array of labeled path triples")
    args = parser.parse_args()
    folder = args.output.resolve()
    folder.mkdir(parents=True, exist_ok=False)
    executables = dict(baseline=args.baseline, candidate=args.candidate)
    result = (challenge(args.phase15.resolve(), folder, executables) if args.phase15
              else archive(args.plan.resolve(), folder, executables))
    write(folder / "summary.json", result)
    print(json.dumps(result, indent=2))
