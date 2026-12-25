# Checking the final holdout

Run `python -B validation/audit25.py` from the repository root with Python 3.11 or newer. It needs no network or additional packages. It checks the recorded hashes, cohort, pair allocation, expected event counts, per-mode ledger totals and the recorded parity count. It cannot regenerate the original reports or independently verify their contents from hashes.

## Evidence and sampling

- [Freeze](phase25-freeze.json), [plan](phase25-plan.md) and [lock](phase25-lock.json) record the RC10 archive and local seal. The timestamps are local records without an external timestamp authority.
- [Sources](phase25-sources.json) gives repository IDs, source URLs, file and SBOM hashes. GitHub search selected active non-forks with 30–149 stars, excluding archived projects. Screening excluded 202 HTTP 404 cases, 26 with insufficient reachable packages and 10 outside size or edge limits. The 100 selected projects had unique IDs, 200 distinct file hashes and 100 distinct SBOM hashes. The exclusion history covered 3,247 name keys, 2,100 earlier repository IDs, 1,418 file fingerprints and 20,967 document hashes. Dependencies may overlap.
- We processed manifest and lockfile pairs with Trivy 0.70.0 (73), Syft 1.29.0 (12) and CycloneDX npm 4.1.1 (15). We required flat, schema-valid CycloneDX 1.6 inventories with a resolvable root, unique references, no dangling links, services or provides, at least two edges and at most 650 nodes. Syft file roots could be isolated. No source projects were run.
- Two waves of 50 produced 60 distinct pairs each. No Syft–Syft pair was allowed. Syft always occupied the second position. Of the 100 projects, 60 occur twice and 40 occur three times. Repeated cases are correlated.
- For each pair, use [the mutation generator](phase15_labels.py) for two edge cuts, two removals, three gains, three combined changes and three controls. Run CycloneDX CLI 0.33.1, sbomasm 2.1.3 and cdx-ev 1.2.8 once each in flat and hierarchical modes. The archived [driver](phase25/prepare.py) uses the cdx-ev entry point in a persistent interpreter.
- [Labels](phase25-labels.json) encode each truth item as source role, SG008 gain or SG009 loss, and a zero-based index into `purls`. Two traversals must agree. Stop at the opposite root. [Scoring](phase25/evaluate.py) checks witness paths and selected references. [Report hashes](phase25-reports.json) identify the compressed records. Each [CSV](phase25-cases.csv) row gives the four exit codes, path counts, assignment counts and decision reasons. The aggregate `controls` includes all 1,560 constructed cases, of which 1,200 are mutations.

## Separate check of the original files

With the local archive and `packageurl-python` installed, run `python -B validation/verify25.py PATH_TO_EVIDENCE_ZIP`. This post-study script uses recursive SQLite queries instead of the original traversals. It checks source, output and compressed report hashes and compares the full event multisets. It shares the root labels and PURL parser. It requires the private evidence ZIP, which is separate from the GitHub assets.

## Limits of replay

The [study scripts](phase25/) are preserved as run, including machine-specific tool paths. The Rust adapter's inherited RC9 comment describes its origin. The linked core was frozen RC10. To build a fresh adapter, copy `phase25/phase25.rs` from this directory to `crates/sbomguard-core/examples/phase25.rs` in a scratch checkout and run `cargo build --locked --release -p sbomguard-core --example phase25`. Feed one JSON array of three file paths per line in source A, source B, merged order.

Raw manifests, inventories, outputs, exclusion pools and compressed reports stay in the local evidence archive. Re-fetching branch URLs can return changed files. Check file hashes first. Regeneration can also change identifiers and timestamps. A fresh run is a replication, and the public ledger audit is a recount. See [the interpretation](../docs/phase-25.md).
