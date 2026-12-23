# Benchmark method

Build with stable Rust and use Python 3.11+ with the pinned psutil dependency. Run from the repository root on an otherwise idle machine. The script writes a new result file at the supplied path. Avoid overwriting the reference results.

```powershell
. ./scripts/Use-Rust.ps1
python -m venv .venv
.venv/Scripts/python.exe -m pip install -r benchmarks/requirements.txt
cargo build --workspace --release --locked
$target = (cargo metadata --no-deps --format-version 1 | ConvertFrom-Json).target_directory
.venv/Scripts/python.exe benchmarks/run.py "$target/release/sbomguard.exe" local-benchmark.json
```

For a smoke run add `--quick --repeats 1`. On Linux use the executable without the .exe suffix and the virtual environment under bin.

Each size gives half its merged nodes to each source. The harness writes deterministic binary trees, adds forward edges for the DAG case, substitutes a target for the redirect case and varies only versions for most nodes in the repeated-name case. Setup is outside timing. The harness checks verdicts, including the expected SG005 in the redirect case. It measures the text CLI end to end with a warm-up followed by seven fresh processes. It collects the peak working set on Windows or resident memory elsewhere in an additional trial sampled every 2 ms. Very short processes can yield no sample.

Both files include platform metadata, the executable SHA-256 and individual times. The initial pre-index run used two measured processes and an intermediate binary. The full candidate run used the version index. These are local measurements, with no claim about other systems, concurrent tasks, large JSON/HTML reports or worst-case graphs.
