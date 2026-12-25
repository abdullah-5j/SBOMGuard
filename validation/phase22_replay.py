"""Run the Phase 21 plan plus structural cases with a phase21_batch executable."""
import hashlib
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path


def plan(root, study):
    cases = json.loads((study / "plan.json").read_bytes())
    for pair, mode, _, paths in json.loads((study / "targeted.json").read_bytes()):
        cases.append(["21", f"{pair}/{mode}", [
            Path(p).relative_to(root).as_posix() for p in paths
        ]])
    return cases


def replay(root, cases, exe, dest):
    @lru_cache(None)
    def digest(path):
        return hashlib.sha256((root / path).read_bytes()).hexdigest()

    def process(batch):
        data = "".join(json.dumps(paths) + "\n" for _, _, paths in batch)
        out = subprocess.run([exe], cwd=root, input=data.encode(),
                             stdout=subprocess.PIPE, check=True)
        return out.stdout.splitlines()

    workers = 6
    with ThreadPoolExecutor(workers) as pool:
        jobs = [pool.submit(process, cases[i::workers]) for i in range(workers)]
        keys = [":".join(map(digest, paths)) for _, _, paths in cases]
        parts = [job.result() for job in jobs]
    assert sum(map(len, parts)) == len(cases)
    with dest.open("w", encoding="utf8") as f:
        for i, (group, label, _) in enumerate(cases):
            row = json.loads(parts[i % workers][i // workers])
            print(json.dumps(dict(group=group, label=label, key=keys[i], result=row)), file=f)
    print(dest.name, len(cases), len(set(keys)))


if __name__ == "__main__":
    root, study, exe, dest = map(lambda x: Path(x).resolve(), sys.argv[1:])
    replay(root, plan(root, study), exe, dest)

