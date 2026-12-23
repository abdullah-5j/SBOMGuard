# Phase 14 paired replay

Start in the RC7 source directory. The [research report](../docs/phase-14.md) defines the metrics. Use Python 3.11 or newer. All verification runs are local.

## Public audit

```powershell
python -B validation/render14.py phase14.html
.\scripts\check.ps1
```

The renderer uses only the Python standard library. It checks source hashes, the Phase 13 label digest, per-case counts, prior detections, mapping and root error counts, policy ordering, guard coverage and namespace totals. The HTML includes a searchable table and does not contact external services. A count audit alone cannot reconstruct raw path witnesses. The Rust suite uses synthetic fixtures.

## Replay with frozen evidence

Use the private Phase 13 evidence archive extracted into `evidence13` and the Windows x64 executables from the RC6 and RC7 archives extracted separately. The [Phase 13 protocol](phase13-replay.md) documents the original inputs and collection. Regenerated third-party output files can have different identifiers and hashes. The scripts reject drift. Both report archives contain local paths and third-party data. Keep them outside the public source tree.

```powershell
python -m venv .venv
$py = ".\.venv\Scripts\python.exe"
& $py -m pip install -r validation/requirements-phase09.txt
$root = ".\evidence13"
$old = ".\rc6\sbomguard.exe"
$new = ".\rc7\sbomguard.exe"
$out = ".\reports14"
& $py -B validation/phase14_run.py $root $old $new $out --jobs 6
& $py -B validation/phase14_score.py $root $out --check
& $py -B validation/phase14_guards.py $root $new --check
```

The runner needs a fresh output directory. It checks both frozen executable hashes, the original inputs, labels and merger output digests. Each gzip record includes the RC6 graph report body, the RC7 default report and policy decisions. All four RC7 policies must agree on evidence. To recount an existing run, skip the runner and use the extracted Phase 14 archive's `reports` directory as `$out`.

The scorer validates witnesses against the raw documents and known control placements. It compares event sets by role, direction and canonical versioned PURL. It checks root pointers and compares full mapping arrays. It also reconstructs every graph or assembly exception independently from raw component and dependency declarations. One broken output has no reachability label.

The guard script correlates the 102 npm losses with source and output PURLs. It removes the first target on the first nonempty non-metadata dependency row in each allowed assembly review. The altered copies live in a temporary directory. The check requires a policy block, which may reflect either Review or Inconsistent. This challenge tests the decision rule separately from event recall.

## Reproduce the 42 namespace probes

The pinned sbomasm 2.1.3 executable must match the SHA-256 in [the probe ledger](phase14-namespace.json). Use a fresh output directory. The schema files come from the Phase 13 workspace.

```powershell
$env:ASM_BIN = ".\tools\sbomasm.exe"
& $py -B validation/phase14_namespace.py $root .\scope-tests --check
```

See the [minimal standalone reproduction](../docs/sbomasm-namespace.md). These probes and the separate 252 policy challenges do not enter the paired totals. Omit `--check` only when intentionally writing new research ledgers in a separate copy.
