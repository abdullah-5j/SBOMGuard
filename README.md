<h1 align="center"><img src=".github/sbomguard.png" width="216" alt="SBOMGuard"></h1>

<p align="center"><strong>Did your SBOM merge change which application depends on a package?</strong></p>

<p align="center">
  <a href="#try-it">Try it</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#research">Research</a> ·
  <a href="#check-your-own-merge">CLI guide</a> ·
  <a href="examples/README.md">Examples</a> ·
  <a href="paper/SBOMGuard-RC7.pdf">Paper (PDF)</a>
</p>

SBOMGuard checks whether a merge preserved the dependencies declared in two software bills of materials (SBOMs). Give it the two source files and the merged file. It follows each application’s paths through the merged graph and shows you the JSON entries behind each change.

The [Rust CLI](crates/sbomguard-cli/src/main.rs) and [library](crates/sbomguard-core/src/lib.rs) run locally and read **CycloneDX 1.6 JSON**.

## Same packages, different application

Two applications use a library called `transport`. Only `checkout` reaches `receipt`. After the merge, every package is still there and the number of links is unchanged. Which team should investigate an advisory for `receipt`?

```text
Source SBOMs                          Merged SBOM

checkout → transport → receipt        checkout → transport
catalog  → transport                  catalog  → transport → receipt
```

The merged file points to the catalog team. The source files point to checkout. The difference comes down to which copy of `transport` owns one link.

## Try it

Run the example with [stable Rust and Cargo](https://rustup.rs/).

```sh
git clone https://github.com/abdullah-5j/SBOMGuard.git
cd SBOMGuard
cargo run --locked -q -p sbomguard-cli -- verify examples/phase04/a.json examples/phase04/b.json examples/phase04/merged.json
```

Selected lines from the report show what changed for each application.

```text
Review | 2 finding(s)
SG008  catalog@1 now reaches receipt@1
SG009  checkout@1 no longer reaches receipt@1
Declared links | 3 preserved, 0 lost, 0 added, 0 exempt
```

Open [checkout](examples/phase04/a.json) and [catalog](examples/phase04/b.json). Both call their own copy of `transport` by the local ID `tx`. In the [merged file](examples/phase04/merged.json), those copies become `tx-1` and `tx-2`. Follow `/dependencies/3/dependsOn/0` to see the link to `receipt` on `tx-2`, the copy used by `catalog`.

## How it works

1. **Resolve references within each file.** A CycloneDX `bom-ref` belongs to one document. The [reader](crates/sbomguard-core/src/document.rs) records where each component and dependency appears.
2. **Match components across files.** The [identity resolver](crates/sbomguard-core/src/context.rs) uses package URLs, declared hashes and where components sit in the document. It keeps [ambiguous matches](examples/phase03/) unresolved. Using the very dependency under test to choose a build could hide a redirect.
3. **Compare application paths.** The [graph comparison](crates/sbomguard-core/src/reconcile.rs) checks direct links and the packages each application reaches through them. The report distinguishes observed changes from inferred ones and records which links it skipped.

## Research

### What survives a real merge?

We paired **100 SBOMs** from npm, Python, Go, Rust and Linux containers. The [input manifest](validation/phase13-sources.json) includes `actions/setup-java`, Starlette, Lip Gloss, xsv and the Caddy Alpine image. We used CycloneDX npm, Syft and Trivy to generate the inventories.

We ran 50 pairs in both input orders across seven modes in CycloneDX CLI 0.33.1, sbomasm 2.1.3 and cdx-ev 1.2.8. That produced **700 merged files**. For each application, we independently traced which versioned packages it could reach. We could compare 699 graphs with the RC5 and RC6 reports. One graph had ambiguous references, so we excluded it from path scoring.

[Study design and results](docs/phase-13.md) · [Replay instructions](validation/phase13-replay.md)

### How do we measure missed paths and false alarms?

We froze RC7 before selecting [150 new projects](validation/phase15-sources.json), including Gitleaks, Ratatui and yt-dlp. We then removed links, removed components and added links between applications. We recorded the expected paths before running SBOMGuard.

- Across **2,000 controlled mutations**, RC7 reported all 11,883 labeled path changes.
- Across **600 controls**, it raised no false path alerts.
- **Review volume remains the main limitation.** With `--strict=graph`, uncertainty about component identity blocked 82 of 200 clean merges even though their paths were preserved.

These numbers describe the controlled study. To recount the published results with Python 3.11 or newer, run the following from the repository root.

```sh
python -B validation/audit15.py
```

[Read the paper](paper/SBOMGuard-RC7.pdf) · [Inspect the case ledger](validation/phase15-cases.json) · [Rebuild the study](validation/phase15-replay.md) · [Browse all research](docs/README.md)

## Check your own merge

Install from the repository root. Put the merged file last.

```sh
cargo install --locked --path crates/sbomguard-cli
sbomguard verify a.json b.json merged.json
sbomguard verify a.json b.json merged.json --html > report.html
sbomguard verify a.json b.json merged.json --json > report.json
```

Use `sbomguard inspect a.json` to check one inventory. Each source needs a nonempty inventory and resolvable references. If both sources declare application roots, they must be distinct.

For CI, start with the [exit codes and review policies](examples/README.md#using-sbomguard-in-ci). **Review exits 0 by default.** Add `--strict` to block every review.

SBOMGuard checks declared relationships. It cannot tell you what ran in production or whether the source inventories were complete. Check `coverage` and `skipped_links` in the JSON report before relying on a pass.

## Project

[Contributing](CONTRIBUTING.md) · [Report a problem](SECURITY.md) · [Citation](CITATION.cff)

`0.1.0-rc.7` is an unsigned evaluation candidate. [Release notes](CHANGELOG.md) · [MIT license](LICENSE)
