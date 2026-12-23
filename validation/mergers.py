"""Optional external merger run. Supply verified executables via CDX, ASM_BIN, CDX_EV."""
import argparse
import concurrent.futures
import json
import os
from pathlib import Path
import subprocess

from study import inputs

PAIRS = [("trivy", "gomod"), ("trivy", "cdxgen12"), ("npm-dev", "python-poetry")]
MODES = ("cdx-flat", "cdx-hier", "asm-flat", "asm-hier", "asm-assembly", "ev-flat", "ev-hier")


def run(job):
    left, right, mode, output, binaries, inputs_dir = job
    tool, style = mode.split("-")
    paths = [str(inputs_dir / (name + ".json")) for name in (left, right)]
    target = f"{left}_{right}_{mode}.json"
    if tool == "cdx":
        args = ["merge", "--input-files", *paths, "--output-file", target, "--output-version",
                "v1_6", "--name", "aggregate", "--version", "1.0.0"]
        if style == "hier":
            args.append("--hierarchical")
    elif tool == "asm":
        flags = {"flat": ["-f"], "assembly": ["-a"], "hier": []}[style]
        args = ["assemble", "-n", "aggregate", "-v", "1.0.0", "-t", "application",
                "-e", "1.6", "-o", target, *flags, *paths]
    else:
        args = ["merge", *paths, "-o", target]
        if style == "hier":
            args.append("--hierarchical")
    proc = subprocess.run([binaries[tool], *args], capture_output=True, cwd=output, timeout=180)
    if proc.returncode:
        (output / (target + ".log")).write_bytes(proc.stdout + proc.stderr)
    return {"left": left, "right": right, "mode": mode, "file": target, "merger_exit": proc.returncode}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cache", type=Path)
    ap.add_argument("output", type=Path, help="New folder for downloaded-data derivatives")
    args = ap.parse_args()
    inputs(args.cache, False)
    binaries = {tool: str(Path(os.environ[key]).resolve(strict=True))
                for tool, key in zip(("cdx", "asm", "ev"), ("CDX", "ASM_BIN", "CDX_EV"))}
    for tool, expected in (("cdx", "0.33.1"), ("asm", "2.1.3"), ("ev", "1.2.8")):
        output = subprocess.check_output([binaries[tool], "version" if tool == "asm" else "--version"], text=True)
        if expected not in output:
            raise ValueError(f"Expected {tool} {expected}")
    args.output.mkdir(parents=True, exist_ok=False)
    jobs = [(a, b, mode, args.output.resolve(), binaries, args.cache.resolve())
            for x, y in PAIRS for a, b in [(x,y), (y,x)] for mode in MODES]
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        results = list(pool.map(run, jobs))
    (args.output / "runs.json").write_text(json.dumps(results, indent=2), encoding="utf8")
    print(len(results), "attempts,", sum(row["merger_exit"] != 0 for row in results), "nonzero exits")


if __name__ == "__main__":
    main()
