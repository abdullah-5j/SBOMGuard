# Phase 13 replay

Work from the RC6 source archive. RC5 is preserved in the earlier release archive. Use Python 3.11 or newer and the original line endings. The Phase 13 manifest includes source URLs, content hashes, image digests and rejected candidates. No SBOMGuard finding was used to select inputs.

## Public count audit

```powershell
python -m venv .venv
$py = ".\.venv\Scripts\python.exe"
& $py -m pip install -r validation/requirements-phase09.txt
& $py -B validation/test_phase11.py
& $py -B validation/render13.py phase13.html
.\scripts\check.ps1
```

The renderer checks the frozen hashes, input and pair balance, positive denominators, policy decisions and aggregate counts from the public ledger. It does not validate every raw witness without the private archive. The Rust suite covers competing identities, removed declarations, changed links with missing PURLs, duplicate and dangling references, added provides relationships, option conflicts and all three CLI formats.

## Exact local replay

Use a fresh working copy of the private archive and the original Windows x64 executables from RC5 and RC6. Do not distribute raw upstream documents or unredacted reports without checking upstream permissions. The original reports include local paths. The archive includes inventories and merger outputs. It omits image layers and installed tools.

```powershell
$root = ".\evidence13"
$old = ".\rc5\sbomguard.exe"
$new = ".\rc6\sbomguard.exe"
$out = ".\scratch\phase13-paired"
Expand-Archive ..\SBOMGuard-phase13\LOCAL-ONLY-evidence.zip $root
& $py -B validation/phase13_labels.py $root --check
& $py -B validation/phase13_score.py $root "$root\reports" --check
& $py -B validation/phase13_audit.py $root "$root\reports" --check
& $py -B validation/phase13_run.py $root $old $new $out --jobs 6
& $py -B validation/phase13_score.py $root $out --check
```

Label replay regenerates the controls in place and compares serialized labels. The CLI runner compares both default and strict outputs byte for byte between releases and verifies the graph policy leaves diagnostic evidence intact. Each comparison uses identical input paths. The runner requires a new report directory. The scorer verifies input and output digests, evidence paths, explicit placements and graph policy exceptions. The separate `phase13_regression.py` takes the earlier Phase 11 evidence directory, Phase 12 reports directory and RC6 binary. It checks the 245 previous controls and is outside the new study totals.

## Collection and tooling

The original run used Node 24.21.0, npm 11.19.0, CycloneDX npm 4.1.1, Syft 1.29.0 and Trivy 0.70.0 on Windows. See [the collection rules](phase13-plan.md), [candidate order](phase13-pool.json) and [original cohort](phase13-sources.json). The inventory generation scripts use lockfiles and public image metadata. Project installation and lifecycle scripts are disabled. We retained generated CycloneDX 1.6 JSON and raw tool output.

For a new collection, use a separate checkout and work directory. Put the pinned Syft executable in WORK/tools/syft.exe. In WORK/tools use a package.json with dependency `@cyclonedx/cyclonedx-npm` at exact version `4.1.1`, copy `phase13-npm-lock.json` as package-lock.json and run `npm ci --ignore-scripts --no-audit --no-fund`. Run `phase13_collect.py WORK TRIVY_EXE` then `phase13_merge.py WORK --new` with CDX, ASM_BIN and CDX_EV set to the Phase 09 tool paths. These scripts require the expected tool versions and lock hashes. `phase13_labels.py WORK` creates the independent labels. To resume interrupted merger collection use `--resume` and the same manifest and toolchain. This checks every completed checkpoint hash and sets aside uncheckpointed files.

A fresh download can change branch content, registry tags and generator timestamps. Keep a new cohort, labels and lock in a separate study. The paired replay intentionally rejects changed labels. The published binaries, evidence and label hashes identify the experiment reported here.
