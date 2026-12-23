"""End-to-end CLI benchmark. Run against a release build, outside parallel CI."""
import argparse
import hashlib
import json
import os
import platform
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

import psutil


def build(folder, size, case):
    merged = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [], "dependencies": []}
    paths = [folder / x for x in ("a.json", "b.json", "merged.json")]

    def write(path, doc):
        path.write_text(json.dumps(doc, separators=(",", ":")), encoding="utf8")

    for side, path in zip("ab", paths[:2]):
        nodes, rows = [], []
        for i in range(size):
            name = "lib" if i and case == "versions" else f"{side}-{i}"
            version = str(i * 2 + int(side == "b")) if case == "versions" else "1"
            key = f"{side}{i}"
            node = {"type": "library" if i else "application", "name": name, "version": version,
                    "purl": f"pkg:generic/{name}@{version}", "bom-ref": key}
            targets = [f"{side}{j}" for j in (2*i+1, 2*i+2) if j < size]
            if case == "dag" and i + 3 < size and f"{side}{i+3}" not in targets:
                targets.append(f"{side}{i+3}")
            nodes.append(node)
            rows.append({"ref": key, "dependsOn": targets})
        write(path, {"bomFormat": "CycloneDX", "specVersion": "1.6",
                     "metadata": {"component": nodes[0]}, "components": nodes[1:], "dependencies": rows})
        merged["components"].extend(nodes)
        merged["dependencies"].extend(rows)
    if case == "redirect":
        merged["dependencies"][0]["dependsOn"][0] = "b1"
    write(paths[2], merged)
    return paths, sum(len(row["dependsOn"]) for row in merged["dependencies"])


def check(proc, case):
    if case == "redirect":
        ok = proc.returncode == 1 and proc.stdout.startswith(b"Inconsistent | 1 ") and b"SG005" in proc.stdout
    else:
        ok = proc.returncode == 0 and proc.stdout.startswith(b"Pass | 0 ") and b"Skipped" not in proc.stdout
    if not ok:
        raise RuntimeError((case, proc.returncode, proc.stdout[:250], proc.stderr[:250]))


def measure(exe, paths, case, repeats):
    cmd = [exe, "verify", *paths]
    samples = []
    for i in range(repeats + 1):
        start = time.perf_counter_ns()
        proc = subprocess.run(cmd, capture_output=True, timeout=120)
        elapsed = (time.perf_counter_ns() - start) / 1e6
        check(proc, case)
        if i:
            samples.append(round(elapsed, 3))
    # Separate trial so memory sampling does not affect elapsed-time measurements.
    peak = 0
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        try:
            process = psutil.Process(child.pid)
            deadline = time.monotonic() + 120
            while child.poll() is None and time.monotonic() < deadline:
                mem = process.memory_info()
                peak = max(peak, getattr(mem, "peak_wset", mem.rss))
                time.sleep(0.002)
        except psutil.NoSuchProcess:
            pass
        stdout, stderr = child.communicate(timeout=10)
        check(subprocess.CompletedProcess(cmd, child.returncode, stdout, stderr), case)
    return {"samples_ms": samples, "median_ms": round(statistics.median(samples), 3),
            "peak_mib": round(peak / 1048576, 2) if peak else None}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--repeats", type=int, default=7)
    parser.add_argument("--quick", action="store_true")
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("repeats must be positive")
    exe = args.binary.resolve()
    report = {"version": subprocess.check_output([exe, "--version"], text=True).strip(),
              "binary_sha256": hashlib.sha256(exe.read_bytes()).hexdigest(),
              "platform": platform.platform(), "cpu": platform.processor(),
              "logical_cpus": os.cpu_count(), "ram_gib": round(psutil.virtual_memory().total / 2**30, 1),
              "python": platform.python_version(), "psutil": psutil.__version__,
              "metric": "sampled peak working set" if os.name == "nt" else "sampled RSS", "cases": []}
    cases = [("tree", n) for n in (500, 2500, 5000, 10000)]
    cases += [("dag", 5000), ("redirect", 5000), ("versions", 500), ("versions", 2500)]
    if args.quick:
        cases = [(name, 50) for name in ("tree", "dag", "redirect", "versions")]
    with tempfile.TemporaryDirectory() as tmp:
        for case, size in cases:
            paths, edges = build(Path(tmp), size, case)
            result = {"shape": case, "merged_nodes": size * 2, "merged_links": edges,
                      "input_bytes": sum(p.stat().st_size for p in paths)}
            result.update(measure(exe, paths, case, args.repeats))
            report["cases"].append(result)
            print(case, size * 2, result["median_ms"], result["peak_mib"], flush=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf8")


if __name__ == "__main__":
    main()
