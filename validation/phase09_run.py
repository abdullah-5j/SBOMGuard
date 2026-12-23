"""Run the 22 published Phase 09 pairings, preserving the raw tool outputs."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import subprocess

from mergers import MODES, run
from study import invoke, schema_checker

HERE = Path(__file__).resolve().parent
PLAN = json.loads((HERE / "phase09-sources.json").read_bytes())


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def write(path, data):
    path.write_bytes((json.dumps(data, indent=2) + "\n").encode())


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    ap = argparse.ArgumentParser()
    for name in ("cache", "schemas", "verifier", "runs"):
        ap.add_argument(name, type=Path)
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--generated", action="store_true", help="Permit regenerated Trivy UUIDs and timestamps")
    args = ap.parse_args()
    cache = args.cache.resolve()
    checker = schema_checker(args.schemas)
    hashes = {}
    for entry in PLAN["inputs"]:
        p = cache / (entry["id"] + ".json")
        hashes[entry["id"]] = sha(p)
        require((args.generated and entry["origin"] != "published") or sha(p) == entry["hash"], str(p))
        require(checker.is_valid(json.loads(p.read_bytes())), "Input schema " + p.name)
        require(invoke(args.verifier.resolve(), "inspect", p)[0] == 0, "Input references " + p.name)
    binaries = {k: str(Path(os.environ[v]).resolve(strict=True)) for k, v in
                zip(("cdx", "asm", "ev"), ("CDX", "ASM_BIN", "CDX_EV"))}
    versions = {"cdx": "0.33.1", "asm": "2.1.3", "ev": "1.2.8"}
    for k, v in versions.items():
        out = subprocess.check_output([binaries[k], "version" if k == "asm" else "--version"], text=True)
        require(v in out, "Expected " + k + " " + v)
    folder = args.runs.resolve()
    folder.mkdir(parents=True, exist_ok=False)
    write(folder / "inputs.json", dict(versions=versions, hashes=hashes, verifier=sha(args.verifier),
                                       launchers={k: sha(Path(v)) for k, v in binaries.items()}))
    jobs = [(l, r, mode, folder, binaries, cache) for a, b in PLAN["pairs"]
            for l, r in ((a, b), (b, a)) for mode in MODES]

    def attempt(job):
        try:
            return run(job)
        except subprocess.TimeoutExpired:
            l, r, mode = job[:3]
            return dict(left=l, right=r, mode=mode, file=f"{l}_{r}_{mode}.json", merger_exit="timeout")

    results = []
    with ThreadPoolExecutor(args.jobs) as pool:
        for row in pool.map(attempt, jobs):
            results.append(row)
            if len(results) % 14 == 0:
                print(len(results), "attempted,", sum(r["merger_exit"] != 0 for r in results), "failed", flush=True)
                write(folder / "runs.json", results)
    require(all(sha(cache / (key + ".json")) == val for key, val in hashes.items()), "Input modified")


if __name__ == "__main__":
    main()
