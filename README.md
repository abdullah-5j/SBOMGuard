<h1 align="center"><img src=".github/sbomguard.png" width="216" alt="SBOMGuard"></h1>

<p align="center"><strong>Did your SBOM merge change which application depends on a package?</strong></p>

<p align="center">
  <a href="#try-it">Try it</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#research">Research</a> ·
  <a href="#check-your-own-merge">CLI guide</a> ·
  <a href="examples/README.md">Examples</a> ·
  <a href="paper/SBOMGuard-1.0.0.pdf">Paper (PDF)</a>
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

### Would it catch a change in a project it had never seen?

We froze RC10 before choosing [100 new Go, Rust, Python and npm projects](validation/phase25-sources.json). For each pair we worked out which packages each application could reach before running the verifier. The versioned 1.0.0 build returned the same reports and policy decisions in all 2,280 cases.

- **1,200 deliberate changes.** SBOMGuard found all 7,254 gains and losses in package reachability. It reported no extra paths and raised no path alerts on 360 controls.
- **720 actual merges.** We saw 26 lost paths in 20 outputs. They came from ten pairs run in two sbomasm modes. [Case 69](docs/phase-25.md) shows why a missing package matters to a specific application.
- **Identity checks.** All 477,893 assignments in the controlled cases agreed with the planted references. The verifier left 13,234 source occurrences unassigned, including deliberately removed packages.

### Should a finding stop a build?

A path alert and a failed CI job answer different questions. The default policy blocked 669 of the 1,200 mutations. Graph and assembly stopped every mutation, but they also stopped 698 and 302 of the 700 merger outputs with unchanged reachability. Try the [one-edge redirect](examples/phase22/) and inspect the decision reason before choosing a policy.

[Read the paper](paper/SBOMGuard-1.0.0.pdf) · [Inspect the ledger](validation/phase25-cases.csv) · [Check the counts](validation/phase25-replay.md) · [Earlier studies](docs/README.md)

## Check your own merge

Install from the repository root. Put the merged file last.

```sh
cargo install --locked --path crates/sbomguard-cli
sbomguard verify a.json b.json merged.json
sbomguard verify a.json b.json merged.json --html > report.html
sbomguard verify a.json b.json merged.json --json > report.json
```

Use `sbomguard inspect a.json` to check one inventory. Each source needs a nonempty inventory and resolvable references. If both sources declare application roots, they must be distinct.

To check repeated rows, conflicting declarations and duplicate targets, try `sbomguard inspect examples/phase21/merged.json`. The [declaration guide](docs/phase-21.md) covers the three checks and the change to SG011 in JSON report v5.

For CI, start with the [exit codes and review policies](examples/README.md#using-sbomguard-in-ci). **Review exits 0 by default.** Add `--strict` to block every review.

SBOMGuard checks declared relationships. It cannot tell you what ran in production or whether the source inventories were complete. Check `coverage` and `skipped_links` in the JSON report before relying on a pass.

## Project

[Contributing](CONTRIBUTING.md) · [Report a problem](SECURITY.md) · [Citation](CITATION.cff)

Version 1.0.0 uses JSON report v5. If you filter by finding code, check the [migration notes](docs/phase-21.md) before upgrading from RC7.

[Release notes](CHANGELOG.md) · [MIT license](LICENSE)
