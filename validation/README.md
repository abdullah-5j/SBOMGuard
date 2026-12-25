# Reproducing the research

For the [final holdout](../docs/phase-25.md), run `python -B validation/audit25.py` with Python 3.11 or newer. [Audit and replay notes](phase25-replay.md) describe how to read the case ledger and the limits of reproduction.

For the [RC7 paper](../paper/README.md), run `python -B validation/audit15.py` from the repository root with Python 3.11 or newer. This checks the published totals offline. See the [full replay instructions](phase15-replay.md) to regenerate the inputs and rerun the verifier.

## Choose a study

| Study | Results | Reproduction |
| --- | --- | --- |
| 100 new projects, 1,200 mutations and 720 merger outputs | [1.0.0](../docs/phase-25.md) | [Recount](audit25.py) · [Methods](phase25-replay.md) |
| 20,066 paired cases and npm qualifier investigation | [RC10](../docs/phase-24.md) | [Recount](audit24.py) · [Ledger](phase24-cases.csv) |
| 250 new projects, 3,000 mutations and 1,800 merger outputs | [RC9](../docs/phase-23.md) | [Recount and methods](phase23-replay.md) |
| Controlled mutations on 150 held-out projects | [RC7](../docs/phase-15.md) | [Audit and replay](phase15-replay.md) |
| Isolated roots, RPM epochs and the [npm collision](../docs/sbomasm-namespace.md) | [RC6 and RC7](../docs/phase-14.md) | [Paired replay](phase14-replay.md) |
| Cross-ecosystem detection and strict mode | [RC5 and RC6](../docs/phase-13.md) | [Holdout replay](phase13-replay.md) |
| Root identity and missing dependencies | [RC4 and RC5](../docs/phase-12.md) | [Paired replay](phase12-replay.md) |
| First frozen cross-ecosystem holdout | [RC4](../docs/phase-11.md) | [Audit and replay](phase11-replay.md) |

The phase numbers identify the study that produced each dataset. For a guide to earlier work, see the [research index](../docs/README.md). Keep the original manifests and locked files unchanged when running a new experiment.

## Original 18-input study

Run from the workspace root. The standard Rust tests need no third-party SBOM downloads. This separate experiment uses [pinned URLs and SHA-256 values](sources.json). Original snapshots and generated output documents stay in the local cache. Public availability alone does not establish permission to redistribute those files.

```powershell
cargo build --workspace --release --locked
$target = (cargo metadata --no-deps --format-version 1 | ConvertFrom-Json).target_directory
$exe = "$target/release/sbomguard.exe"
python -m venv .venv
$py = ".venv/Scripts/python.exe"
& $py -m pip install -r validation/requirements.txt
& $py validation/study.py $exe validation/cache --download --check --output local-study.json
```

Python 3.11+ is recommended. The first run fetches the 18 inputs and three schema files. Remove `--download` to replay offline from cache. A digest mismatch stops the run. The Draft 7 check uses jsonschema-rs 0.65.0 with local schema references and default format handling. The control cases are designed for graph testing. Raw merged output is checked separately against the schema.

## Phase 10 paired replay

Read [the results](../docs/phase-10.md). Use the Python environment from [Phase 09](phase09-replay.md) with `requirements-phase09.txt`. Set `$rc3` to the original RC3 executable and `$rc4` to the new executable. Set `$d` to the extracted Phase 09 evidence directory containing `cache` and `runs`. The Phase 08 cache is separate. Add `--download` to the phase08.py command if that cache is empty.

```powershell
& $py -B validation/phase10.py $rc3 $rc4 $d local-mergers.json
& $py -B validation/phase08.py $rc3 $rc4 validation/cache08 local-controls.json
& $py -B validation/phase08_audit.py $rc4 validation/cache08 local-controls.json local-audit.json --mergers local-mergers.json
& $py -B validation/render10.py local-study.html
```

The first three commands generate new measurements. The renderer reads the frozen Phase 10 ledgers included in the repository. The baseline uses SHA-256 to bind it to the earlier experiments. Rebuilt candidate binaries can have different hashes. Compare individual cases as well as totals.

## Phase 09 external mergers

See [the replay guide](phase09-replay.md) for the five-ecosystem collection and [the study](../docs/phase-09.md) for the independently scored results.

## Phase 08 held-out evaluation

The [study guide](../docs/phase-08.md) includes a standalone reproduction procedure. It uses a separate digest-addressed cache. The [frozen manifest](phase08-sources.json) contains 100 new published CycloneDX files. [The ledger](phase08-results.json) covers both versions, and [the audit](phase08-audit.json) includes the 50 additional real-input pairs.

## Phase 07 paired run and identity audit

Set `$phase06Exe` to the previous RC2 executable. Use the RC3 executable built above as `$exe`.

```powershell
& $py -B validation/compare.py $phase06Exe $exe validation/cache local-comparison.json --check
& $py -B validation/identity.py $exe local-comparison.json validation/cache local-identity.json
& $py -B validation/render.py local-phase07.html --phase07
```

The comparison replays 36 changes and 14 controls without mappings. The audit checks the original placements, 17 constructed identity cases and a separate run using the known npm-local target. Add `--runs validation/runs` to the audit to cross-check the archived output records after generating them below. The renderer reads the checked-in comparison and audit. See [Phase 07](../docs/phase-07.md) for limits on interpreting these results.

## Historical Phase 06 comparison

After populating the verified cache, set `$phase05Exe` and `$phase06Exe` to the extracted executable paths. Both candidates read each generated merge before the script prepares another case.

```powershell
& $py -B validation/compare.py $phase05Exe $phase06Exe validation/cache local-comparison.json --check
```

Read the [scoring criteria and report changes](../docs/phase-06.md) alongside the [case-by-case results](phase06-comparison.json).

## Rerun the external tools

Install the versions listed in [the study](../docs/phase-05.md) from their upstream projects. Set `CDX`, `ASM_BIN` and `CDX_EV` to their full executable paths. The script checks versions, requires a fresh output directory and runs only on the three pinned pairs.

```powershell
& $py validation/mergers.py validation/cache validation/runs
& $py validation/study.py $exe validation/cache --runs validation/runs --check --output local-mergers.json
```

Without `--runs`, the check compares input projections and control verdicts only. With it, the check also compares the normalized matrix against [Phase 07](phase07-study.json), [Phase 06](phase06-study.json) or the original [Phase 05](results.json) record, selected by CLI version. The recorded runs used Windows x64. Review any differences before changing expectations. Do not commit third-party downloads or local run directories.
