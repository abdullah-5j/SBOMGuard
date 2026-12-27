"""Smoke-test the packaged CLI without network or writable container storage."""
import json
from pathlib import Path
import subprocess
import sys

image = sys.argv[1]
example = Path("examples/phase04").resolve(strict=True)
base = ["docker", "run", "--rm", "--read-only", "--network=none", "--cap-drop=ALL",
        "--mount", f"type=bind,source={example},target=/data,readonly", image]


def run(code, *args):
    result = subprocess.run([*base, *args], capture_output=True, text=True, timeout=90)
    if result.returncode != code:
        raise RuntimeError((args, result.returncode, result.stderr))
    return result.stdout


if run(0, "--version").strip() != "sbomguard 1.0.0":
    raise RuntimeError("Unexpected version")
for code, flags in [(0, []), (1, ["--strict"])]:
    report = json.loads(run(code, "verify", "a.json", "b.json", "merged.json", "--json", *flags))
    if (report["verdict"] != "Review" or report["exit_code"] != code or
            sorted(f["code"] for f in report["findings"]) != ["SG008", "SG009"]):
        raise RuntimeError("Unexpected dependency report")
run(2, "verify")
print("Container passed version, mounted SBOMs, SG008/SG009 and exit codes 0/1/2.")
