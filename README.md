# SBOMGuard

**Check what changed when two CycloneDX SBOMs were merged.** SBOMGuard follows each application’s dependency paths, checks where components ended up and points to the JSON declarations behind a finding. The Rust CLI runs locally.

[Quick example](#try-it) · [Research paper](paper/SBOMGuard-RC7.pdf) · [Holdout results](docs/phase-15.md) · [npm collision](docs/sbomasm-namespace.md) · [Reproduce](validation/phase15-replay.md) · [MIT](LICENSE)

## Try it

With stable Rust and Cargo, run this command from the checkout.

```sh
cargo run --locked -q -p sbomguard-cli -- verify examples/phase04/a.json examples/phase04/b.json examples/phase04/merged.json
```

The example returns **Review**. Checkout loses its route to receipt (SG009), and catalog gains one (SG008). The direct package relationships survived the merge. The application that reaches the package changed.

```sh
cargo build --release --locked
./target/release/sbomguard verify a.json b.json merged.json --strict=graph --json
./target/release/sbomguard verify a.json b.json merged.json --html > report.html
```

Use your own three CycloneDX 1.6 JSON documents in place of the filenames. On Windows the executable is `target\release\sbomguard.exe`. The default policy allows Review. Use `--strict` to block every Review, `--strict=graph` to allow verified identity-only reviews or `--strict=assembly` to also allow omitted empty leaf lists under a verified wrapper. Exit 2 signals invalid input or usage. Inspect the coverage and skip reasons before relying on any passing decision.

## Research snapshot

**0.1.0-rc.7 · Unsigned evaluation candidate.** We froze RC7 before testing 150 previously unused projects. It detected 11,883 of 11,883 labeled path changes in 2,000 controlled mutations, with zero false path alerts in 600 controls. All 1,004,421 explicit component assignments agreed with known placements. Assignment coverage was 96.55%. Graph policy still blocked 82 of 200 clean unions.

The holdout measures controlled changes. Separate real merger tests isolated an [npm scope collision in sbomasm 2.1.3](docs/sbomasm-namespace.md). Read the [study and limitations](docs/phase-15.md) or check the public counts locally.

```sh
python -B validation/audit15.py
python -B validation/render15.py phase15.html
```

## Earlier studies

[Phase 14 replay](docs/phase-14.md) · [npm collision](docs/sbomasm-namespace.md) · [Phase 13 generalization](docs/phase-13.md) · [Phase 12 paired study](docs/phase-12.md) · [Phase 11 holdout](docs/phase-11.md) · [Phase 10 comparison](docs/phase-10.md) · [Phase 09 merger study](docs/phase-09.md) · [Phase 08 evaluation](docs/phase-08.md) · [Phase 07 identity results](docs/phase-07.md) · [Phase 06 paired replay](docs/phase-06.md) · [Phase 05 results](docs/phase-05.md) · [Reproduce the study](validation/README.md) · [Benchmarks](benchmarks/README.md) · [Release notes](CHANGELOG.md)

<details>
<summary>Previous evaluation summaries</summary>

## Phase 14 paired evaluation

RC7 recovered all 155 previously missed changes on the Phase 13 controls. It detected 1,777 of 1,777 controlled changes and all 120 real losses on 699 comparable outputs. Component mappings stayed identical across 945 cases. One output had duplicate IDs. This is a replay on known data. [Results and limits](docs/phase-14.md) · [Reproduce](validation/phase14-replay.md) · [Minimal sbomasm example](docs/sbomasm-namespace.md)

Use `--strict` to block all reviews. Use `--strict=graph` to permit verified identity-only reviews when source declarations are preserved. Choose `--strict=assembly` only if your workflow accepts omitted empty dependency lists under a verified aggregate root. Both policies keep the Review verdict and report why the check passed or blocked.

```powershell
.\sbomguard.exe verify examples/phase13/a.json examples/phase13/b.json examples/phase14/wrapped.json --strict=assembly --json
```

This example exits 0 under assembly policy and 1 under graph policy. Both report the same evidence.

## Phase 13 cross-ecosystem evaluation

Across 100 unseen SBOMs from three generators, RC5 and RC6 detected all 120 real path losses on 699 comparable merger outputs. Controlled recall was 91.28% with zero observed false path claims. Most misses involved previously isolated roots. [Study and limits](docs/phase-13.md) · [Reproduction](validation/phase13-replay.md)

RC6 adds an opt-in CI policy. Bare `--strict` still blocks every Review. With `--strict=graph`, identity-only reviews can exit zero after an exact declaration check. The verdict and findings remain available. Clean-control blocks fell from 50 to 30. All 195 changed controls and all 700 real outputs still blocked.

```powershell
.\sbomguard.exe verify examples/phase13/a.json examples/phase13/b.json examples/phase13/merged.json --strict=graph --json
```

## Phase 12 root identity and dependency loss

RC5 recovered 510 previously missed root-to-package relationships on the same 945 Phase 11 cases. It traced 31,760/31,760 changes in 636 comparable real outputs and 824/824 changes in controlled graphs. Neither version raised a false path alert in the 440 negative merger outputs or 50 clean controls. Strict policy still blocked 49 clean controls. This is a replay on known cases. [Read the limits and results](docs/phase-12.md) or [reproduce the comparison](validation/phase12-replay.md).

## Phase 11 independent holdout

Frozen RC4 identified 31,624 of 31,760 changed root-to-package relationships across 636 comparable merger outputs from 50 new inputs. We observed zero false path alerts across 440 negative outputs. Another 64 outputs had duplicate references. All misses occurred on one container pair. In separate controls, adding a version to the merged root suppressed all 268 expected gains. [See the results and limits](docs/phase-11.md) or [replay the study](validation/phase11-replay.md).

## Phase 10 provenance-aware reconciliation

RC4 identifies routes through shared components even when a build cannot be assigned. On the frozen Phase 09 files it explained 7,678 of 7,678 audited changes in root reachability, up from 624. All 1,000 Phase 08 mutation detections held. This is a replay of known cases. See [the evidence, scope and limitations](docs/phase-10.md).

```powershell
.\sbomguard.exe verify examples/phase10/a.json examples/phase10/b.json examples/phase10/merged.json --json
```

Expect Review with two newly reachable packages. The example retains the unresolved lockfile and root identities.

## Phase 09 external merger evaluation

Three real merger tools produced 308 outputs across npm, Python, Go, Rust and containers. RC3 flagged all 376 duplicate ID groups. The separate reachability check found 7,678 changed root-to-package relationships. RC3 named 624 of them. See [results, limitations and examples](docs/phase-09.md) and [replay instructions](validation/phase09-replay.md).

## Phase 08 validation

On 100 previously unused Maven Central SBOMs, RC3 identified 1,000 of 1,000 controlled changes. RC2 identified 760 on those same files. All 100 clean controls passed in RC3. The experiment deliberately preserved one shared SHA-256 per competing build pair. In a separate test without that evidence RC3 left all 200 ambiguous targets unresolved, including 100 redirects. See the [protocol, results and limits](docs/phase-08.md).

</details>

## Run the Windows candidate

Extract the Windows x64 archive and open PowerShell in its directory. The examples use synthetic data.

```powershell
.\sbomguard.exe --version
.\sbomguard.exe verify examples/phase04/a.json examples/phase04/b.json examples/phase04/merged.json
```

Expect Review with SG008 and SG009. Append `--json` for machine-readable evidence or `--html` for a standalone report. Review exits 0 by default and 1 with `--strict`. Phase 07 identified 34 of 36 changes automatically, up from 32. See [the study and limitations](docs/phase-07.md).

### Inspect a contextual match

```powershell
$files = @("examples/phase07/a.json", "examples/phase07/b.json", "examples/phase07/merged.json")
.\sbomguard.exe verify @files --json
.\sbomguard.exe verify @files --mapping examples/phase07/mapping.json --json
```

The automatic check finds a redirected dependency from the gateway root (SG005) and leaves transport unresolved (SG007). The supplied mapping resolves transport. Both commands exit 1 because the redirect remains. Use independent records to prepare mappings. A wrong assertion can hide a change.

### See a partial comparison

```powershell
.\sbomguard.exe verify examples/phase06/a.json examples/phase06/b.json examples/phase06/merged.json --json
```

Expect Inconsistent with SG005 and SG007. Six of eight declared link occurrences were checkable. The JSON report includes both the verified evidence and the skipped pointers.

## Run the workspace

In PowerShell, open this directory and run the following. The first line selects the existing local Rust environment in the original Codex workspace. On a different computer install stable Rust with Cargo, rustfmt and Clippy first.

```powershell
. ./scripts/Use-Rust.ps1
cargo test --workspace --locked
```

Use `./scripts/check.ps1` to run formatting, Clippy and tests together. Outside Windows, run the Cargo commands from [.github/workflows/ci.yml](.github/workflows/ci.yml). The first build on a new machine requires the dependencies listed in Cargo.lock. Later runs work offline with the local Cargo cache. The test suite needs no merger installation or live network service.

## Trace a merge

```powershell
$files = @("examples/phase04/a.json", "examples/phase04/b.json", "examples/phase04/merged.json")
cargo run --locked -q -p sbomguard-cli -- verify @files
cargo run --locked -q -p sbomguard-cli -- verify @files --html | Set-Content report.html -Encoding utf8
cargo run --locked -q -p sbomguard-cli -- verify @files --json | Set-Content report.json -Encoding utf8
```

All three direct package relationships survive. Checkout loses its route to receipt and catalog gains one. Open `report.html` to inspect both paths or use `report.json` for automation. Add `--strict` to fail a check on any Review verdict. See the [Phase 04 walkthrough](docs/phase-04.md) for the evidence fields, module coverage and exit codes.

## Inspect one SBOM

```powershell
cargo run --locked -q -p sbomguard-cli -- inspect examples/phase03/merged.json --json
cargo run --locked -q -p sbomguard-cli -- verify examples/phase03/a.json examples/phase03/b.json examples/phase03/merged.json
```

The first command shows the inventory, parent pointers, identity evidence, reference findings and declared links. Omit `--json` for a compact listing. Inspection exits with 1 for duplicate or unresolved IDs, 2 for input errors and 0 otherwise. Identity notes alone leave the inspection exit code at 0.

The second command reports **SG007**. Two builds share a package URL and the source has no digest to distinguish them. See [the Phase 03 walkthrough](docs/phase-03.md) to make the result conclusive.

## Reproduce a merger defect

```powershell
cargo run --locked -q -p sbomguard-cli -- verify tests/fixtures/inputs/reuse-id/a.cdx.json tests/fixtures/inputs/reuse-id/b.cdx.json tests/fixtures/out/reuse-id/asm-flat-ab.json
```

Expect **SG005** and exit code **1**. Feature A should depend on utility A, but the merged inventory sends it to utility B. Change the last file to `cdx-hier-ab.json` in the same folder for a clean comparison. By default, exit 0 means Pass or nonblocking Review, 1 means Inconsistent and 2 means an input or usage error.

## What is here

| Location | Purpose |
|---|---|
| [Phase 03 walkthrough](docs/phase-03.md) | Follow a component from JSON through identity matching and comparison |
| [Phase 04 walkthrough](docs/phase-04.md) | Check dependency paths and interpret the versioned report |
| [Context resolver](crates/sbomguard-core/src/context.rs) | Explain candidate evidence and validate optional assignments |
| [Reconciliation engine](crates/sbomguard-core/src/reconcile.rs) | Match packages, compare links and check module reachability |
| [Evidence types](crates/sbomguard-core/src/report.rs) | Rust data structures for reports, mappings and links |
| [Evidence tests](crates/sbomguard-core/tests/phase04.rs) | Verify pointers across the frozen study and exercise path changes |
| [Phase 02 walkthrough](docs/phase-02.md) | Read a real example from the JSON files through the Rust assertions |
| [Core](crates/sbomguard-core/src/lib.rs) | Library entry point, finding codes and verdicts |
| [Document reader](crates/sbomguard-core/src/document.rs) | Reads nested components and resolves document-local IDs |
| [Identity](crates/sbomguard-core/src/identity.rs) | Normalizes package URLs and digests and identifies weak evidence |
| [Parser and identity tests](crates/sbomguard-core/tests/phase03.rs) | 20 tests covering inventory and relationship semantics |
| [CLI](crates/sbomguard-cli/src/main.rs) | File handling, output and exit codes |
| [Regression tests](crates/sbomguard-core/tests/regression.rs) | 112 captured merger cases and 6 build-identity controls |
| [Behavior tests](crates/sbomguard-core/tests/behavior.rs) | 8 tests including independently constructed clean merges for all 8 input pairs |
| [CLI tests](crates/sbomguard-cli/tests/cli.rs) | 16 executable checks |
| [Fixture inventory](tests/fixtures/README.md) | Data provenance, policy and file naming |

## Boundaries

The parser reads the inventory and declared relationships in CycloneDX 1.6 JSON. Full schema validation and comparison of unrelated metadata are outside its scope. Verification needs two nonempty source inventories with resolvable references. If both sources declare a root, the roots must be distinct. Output reference and identity problems limit comparison to supported relationships. Check report version 4 fields `coverage` and `skipped_links` for exact scope. Full module comparison requires an unambiguous root and unaffected paths. A supplementary versioned PURL comparison can run when changed links or uncertain build identity prevent a full comparison. The optional `modules[].provenance.version_support` field identifies the retained descendant used to corroborate an added root version. A pass covers the checks that ran. Inspect module skip reasons when requiring full coverage.

## License and release status

Original SBOMGuard code is distributed under the [MIT License](LICENSE). The external validation corpus is referenced by URL and digest. Third-party software and external inventories retain their own terms. See [contributing](CONTRIBUTING.md), [reporting issues](SECURITY.md) and [release preparation](docs/release.md). Cargo publication is disabled during evaluation.
