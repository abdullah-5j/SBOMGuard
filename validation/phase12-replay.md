# Reproduce the Phase 12 comparison

Use the RC5 source tree and Python 3.11 or newer. The published files support a count and hash check plus an offline dashboard. Run from the directory containing Cargo.toml.

```powershell
python -m venv .venv
$py = ".\.venv\Scripts\python.exe"
& $py -m pip install -r validation/requirements-phase09.txt
& $py -B validation/test_phase11.py
& $py -B validation/phase11_audit.py
& $py -B validation/render12.py phase12.html
.\scripts\check.ps1
```

The renderer checks the candidate source hashes, label digest, matching denominators, aggregate counts and per-case differences. The Rust checks require a working Cargo toolchain. Keep the original protocol and label files byte-identical.

## Exact raw replay

Use the private Phase 11 evidence ZIP, RC4 and RC5 Windows x64 binaries matching the manifests, and a new output folder. The executable archives list their own SHA-256 checksums. A locally compiled executable can have a different hash. The runner requires the pinned binaries. Extract the binaries to separate folders. Set the paths below to those locations.

```powershell
$root = ".\evidence"
$old = ".\rc4\sbomguard.exe"
$new = ".\rc5\sbomguard.exe"
$reports = ".\scratch\phase12-reports"
Expand-Archive ..\SBOMGuard-phase11\LOCAL-ONLY-evidence.zip $root
& $py -B validation/phase11_labels.py $root --check
& $py -B validation/phase12_run.py $root $old $new $reports --jobs 6
& $py -B validation/phase12_score.py $root $reports --check
& $py -B validation/phase12_guards.py $root $new --check
```

The label check regenerates controls inside the extracted working copy and verifies the original digest. The paired runner compares RC4 with the archived baseline, checks both exit policies and stores RC5 JSON locally. The scorer checks raw paths and component assignments and compares the result against both published Phase 12 JSON ledgers. The additional guards have their own denominator. Keep local files private. They include upstream documents and absolute file paths.

The standalone Phase 11 runner expects the RC4 source checkout. Use the paired runner above in this RC5 tree.
