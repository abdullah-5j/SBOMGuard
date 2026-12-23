# Phase 11 replay guide

Run from the SBOMGuard directory with Python 3.11 or newer. The [report](../docs/phase-11.md) interprets the measures. The [protocol](phase11-plan.md) was set before collection. Do not normalize line endings in the protocol, candidate pool or label generator. The lock covers their exact bytes through the input manifest and label hashes.

## Public results

```powershell
python -m venv .venv
$py = ".\.venv\Scripts\python.exe"
& $py -m pip install -r validation/requirements-phase09.txt
& $py -B validation/test_phase11.py
& $py -B validation/phase11_audit.py
& $py -B validation/render11.py phase11.html
```

The public audit checks the cohort, protocol, label and reader digests, case alignment, positive denominators, reported claim counts and aggregate calculations. The public kit includes derived coordinates, labels and case counts. It omits upstream manifests, generated raw documents, executable files and detailed CLI reports. The public results alone cannot independently prove that the raw files matched the ledger.

The labels file has a shared `purls` array. Each `truth` entry stores source role, finding code and a zero-based index into that array. Cases with broken references have no truth array. The matching filename in `phase11-cases.json` supplies observed counts, up to two missed or extra examples, verdict and policy exits. `null` rates have an empty denominator.

## Local raw replay

Use a fresh directory for the private evidence archive. Use the frozen Windows x86-64 RC4 binary from the release ZIP and the full Rust workspace or source ZIP. The source and binary ZIP digests are listed in [the freeze file](phase11-freeze.json). In the following commands the public kit or workspace is the working directory. The executable path should point to the extracted binary. The runner checks all 26 frozen files relative to this working directory. Place the frozen Cargo files and crates here if using the standalone kit.

```powershell
$root = ".\evidence"
Expand-Archive ..\SBOMGuard-phase11\LOCAL-ONLY-evidence.zip $root
$exe = ".\sbomguard.exe"
& $py -B validation/phase11_labels.py $root --check
& $py -B validation/phase11_run.py $root $exe --check
& $py -B validation/phase11_score.py $root --check
& $py -B validation/phase11_audit.py $root
```

The label replay regenerates the controlled files in place. It requires the label bytes to match. The runner compares the default JSON and both policy exit codes, checking strict findings and verdict against default. Each original document path must match its role and filename. Parent directories may change when you extract the private archive. The original reports include local absolute paths. The scorer checks raw witness paths. The last audit independently recounts claims using their endpoint fields and examines additional SG003 cases. Use a working copy. Keep the local evidence ZIP private pending review of upstream redistribution terms.

## Collection and merger protocol

The original pipeline used Trivy 0.70.0 on project files or official Linux amd64 images. See [the ordered candidates](phase11-pool.json), [input URLs, document hashes and exclusions](phase11-sources.json), [collector](phase11_collect.py), [merger runner](phase11_merge.py) and [exact arguments](mergers.py). The launcher hashes and versions appear in [the results](phase11-results.json). Set CDX, ASM_BIN and CDX_EV to CycloneDX CLI 0.33.1, sbomasm 2.1.3 and cdx-ev 1.2.8 respectively.

For a separate replication use a new workspace directory. Run `phase11_collect.py WORKSPACE TRIVY_EXE`, then `phase11_merge.py WORKSPACE --new` and `phase11_labels.py WORKSPACE`. Newly collected files can differ because branch heads, tags, timestamps and generated references change. The exact replay runner intentionally rejects a new cohort or label digest. A new study needs its own input manifest, pre-verification lock and results in a separate copy. Keep this study frozen.
