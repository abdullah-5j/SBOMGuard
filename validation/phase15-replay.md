# Phase 15 holdout replay

[Protocol](phase15-plan.md) · [Frozen release](phase15-freeze.json) · [Study lock](phase15-lock.json) · [Input ledger](phase15-sources.json) · [Truth](phase15-labels.json) · [Case ledger](phase15-cases.json) · [Results](phase15-results.json) · [Performance](phase15-performance.json)

## Public recount

From the source checkout, use Python 3.11 or newer. The count audit uses only the standard library.

```text
python -B validation/audit15.py
python -B validation/render15.py phase15.html
```

The audit verifies the lock, checks cohort and pair balance, and compares per-case counts against labels and published group totals. It cannot establish whether a raw witness was valid without the original evidence. The performance ledger describes the original host run. A new run has different timings.

## Replay on archived evidence

The private archive contains `study`, `reports` and search provenance. Extract it outside the public repository. Use the unsigned Windows x64 binary from the original RC7 archive. A local rebuild can differ in bytes. The hash check deliberately rejects different releases.

```powershell
python -m venv .venv
$py = ".\.venv\Scripts\python.exe"
& $py -m pip install -r validation/requirements-phase09.txt
$root = "..\private-study\study"
$reports = "..\private-study\reports"
& $py -B validation/phase15_rescore.py $root $reports --check
```

For a fresh verifier run use a new output directory. To regenerate the labels first, use a working copy of the study folder because the label builder writes controls and local labels. Always retain `--check` for the frozen study.

```powershell
& $py -B validation/phase15_labels.py $root --check
& $py -B validation/phase15_run.py $root ..\rc7\sbomguard.exe ..\reports15 --jobs 5
& $py -B validation/phase15_rescore.py $root ..\reports15 --check
```

The runner verifies both source and output digests. It times each strict graph and strict assembly invocation, captures decisions and checks that the two reports carry identical evidence. The default and bare strict columns are calculated from the verdict. A repeat run compares the result and case ledgers, excluding timings. Do not publish raw reports or work directories.

## Post-lock compatibility correction

The original scorer stopped on the first context selection. JSON v4 stores `selected` as a pointer string. The older placement checker expected the corresponding candidate object. The [adapter](phase15_rescore.py) resolves the string uniquely within the reported merged candidates before invoking the unmodified checks. It never uses the expected ID to choose a candidate. The [original scorer](phase15_score.py) and study lock are preserved. We rescored the original reports. The [independent pointer check](phase15_pointers.py) follows raw pointers directly in the merged documents and checks all 108 contextual placements without using the candidate list.

```powershell
& $py -B validation/phase15_pointers.py $root $reports
```

## Collection and screening

The [ordered candidate pool](phase15-pool.json) was drawn from GitHub public repository searches sorted by stars, pages 1 and 2 with 100 results per page. Go, Rust and Python used `topic:cli stars:>100`. TypeScript used `topic:github-actions stars:>30`. Forks, archived entries and earlier known families were filtered before screening. The acquisition scripts read only manifest files. No project builds or lifecycle scripts were run. Each accepted source includes the URL, content hashes and generated-document hash. Source URLs that use branch names can change. A new live acquisition is a new sample unless every digest matches.

For an independent collection, use a separate checkout and an empty working directory. Put Syft 1.29.0 at `WORK/tools/syft.exe`. In that tools directory use a package.json with the exact dependency `@cyclonedx/cyclonedx-npm` version `4.1.1`, copy [the generator lock](phase13-npm-lock.json) as package-lock.json and run `npm ci --ignore-scripts --no-audit --no-fund`. The original environment used Node 24 and Trivy 0.70.0. Run `python validation/phase15_collect.py WORK TRIVY_EXE` with the pinned Windows x64 tools. The pool records the attempted order. At acquisition time the first 49 npm candidates were rescreened after tool setup completed. Their corrected results were combined with the remaining candidates in original order, stopping at 30 eligible npm projects. The single retained generator failure is separate from that setup issue.

The Phase 15 input families are checked against Phases 05, 08, 09, 11 and 13, including recorded 11 and 13 exclusions. Later paired phases reused those inputs. Prior names and available digests are used where recorded. This cannot rule out unrecorded aliases or shared dependency code. Filenames and digests in the public ledger are research metadata. Project files and third-party SBOMs stay in the private archive.
