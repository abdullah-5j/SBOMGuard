# Phase 09 replay

Start at the source root or extract the study kit. Read the [study](../docs/phase-09.md) and [input manifest](phase09-sources.json). The viewer can open offline without any tools. To rebuild it from the saved ledger run `python -B validation/render09.py phase09.html`.

## Verify the recorded artifacts offline

The separate local evidence archive contains the 23 original SBOMs, three pinned schemas, untouched output files, recorded tool hashes, verifier findings and scores. Third-party documents retain their own terms. Keep that archive separate from the study kit. Extract it into `validation/local09` so that `cache`, `runs` and `reports` sit immediately below that directory.

```powershell
python -m venv .venv
$py = ".venv/Scripts/python.exe"
& $py -m pip install -r validation/requirements-phase09.txt
$d = "validation/local09"
& $py -B validation/phase09_collect.py $d --check
& $py -B validation/phase09_audit.py "$d/cache" "$d/runs" "$d/reports" "$d/audit.json"
(Get-FileHash "$d/audit.json").Hash -eq (Get-FileHash validation/phase09-results.json).Hash
```

To repeat the actual verification on the captured merger outputs, use the same RC3 executable. The runner checks its SHA-256 against `runs/inputs.json`. Use a fresh reports directory.

```powershell
$sg = "C:\tools\sbomguard.exe"
& $py -B validation/phase09_score.py "$d/cache" $d $sg "$d/runs" "$d/new-reports"
& $py -B validation/phase09_audit.py "$d/cache" "$d/runs" "$d/new-reports" "$d/rechecked.json"
```

## Run the mergers again

Use the pinned versions from the study. Configure the following executable locations for your machine. The CLI runner checks versions before launching any merger.

```powershell
$env:CDX = "C:\tools\cyclonedx-win-x64.exe"
$env:ASM_BIN = "C:\tools\sbomasm.exe"
$env:CDX_EV = "C:\tools\cdx-ev.exe"
& $py -B validation/phase09_run.py "$d/cache" $d $sg "$d/runs-new"
& $py -B validation/phase09_score.py "$d/cache" $d $sg "$d/runs-new" "$d/reports-new"
& $py -B validation/phase09_audit.py "$d/cache" "$d/runs-new" "$d/reports-new" "$d/results-new.json"
```

For a fresh public collection without the evidence archive, choose a new empty `$d` and run the command below before launching the mergers. Append `--generated` to the merger runner in this case. It permits new input hashes for locally produced documents only. The collector checks the project file hashes and image digests. A changed image tag must be investigated before comparing results.

```powershell
& $py -B validation/phase09_collect.py $d --trivy "C:\tools\trivy.exe"
```

The original generator was Trivy 0.70.0 for Windows x64, with ZIP SHA-256 `eea5442eab86f9e26cd718d7618d43899e72a83767619e8bee47911bddbfb825`. It uses CycloneDX inventory output with database updates, telemetry and version checks disabled. No project code is built. No Docker daemon is needed for the remote image inventory. Fresh timestamps, UUIDs, tool ordering or directory names can change file hashes and sometimes merger behavior. Compare new runs on their own evidence and preserve the original ledger.
