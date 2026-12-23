<h1 align="center"><img src=".github/sbomguard.png" width="216" alt="SBOMGuard"></h1>

**Did your SBOM merge change which application depends on a package?**

Give SBOMGuard two software bills of materials (SBOMs) and the file produced by merging them. It traces missing packages, redirected dependencies and changes in reachability back to the exact JSON entries. The Rust CLI runs locally and reads all three files as CycloneDX 1.6 JSON.

[Try it](#try-it) · [Examples](examples/README.md) · [Research](docs/README.md) · [Paper (PDF)](paper/SBOMGuard-RC7.pdf)

## A merge that looks right at first

Both applications use a library called `transport`. The merger keeps both copies and every package, but attaches `receipt` to the wrong copy.

```text
Before the merge                      After the merge

checkout → transport → receipt        checkout → transport
catalog  → transport                  catalog  → transport → receipt
```

A package list alone won't show the difference. SBOMGuard follows the path from each application.

## Try it

With [stable Rust and Cargo](https://rustup.rs/) installed, run the included example from a fresh checkout.

```sh
git clone https://github.com/abdullah-5j/SBOMGuard.git
cd SBOMGuard
cargo run --locked -q -p sbomguard-cli -- verify examples/phase04/a.json examples/phase04/b.json examples/phase04/merged.json
```

These lines from the report show where the dependency moved.

```text
Review | 2 finding(s)
SG008  catalog@1 now reaches receipt@1
SG009  checkout@1 no longer reaches receipt@1
```

Open the [merged file](examples/phase04/merged.json) and look at `/dependencies/3/dependsOn/0`. The reference to `receipt` now belongs to `tx-2`, the copy used by `catalog`.

## Check your own merge

Install the CLI from the repository root. Replace the three filenames with your two source SBOMs followed by the merged SBOM.

```sh
cargo install --locked --path crates/sbomguard-cli
sbomguard verify a.json b.json merged.json
sbomguard verify a.json b.json merged.json --html > report.html
sbomguard verify a.json b.json merged.json --json > report.json
```

Use `sbomguard inspect a.json` to check one inventory. Each source needs a nonempty inventory and resolvable references. If both sources declare application roots, they must be distinct.

For CI, start with the [exit codes and review policies](examples/README.md#using-sbomguard-in-ci). **Review exits 0 by default.** Add `--strict` to block every review.

SBOMGuard checks declared relationships. It cannot tell you what ran in production or whether the source inventories were complete. Check `coverage` and `skipped_links` in the JSON report before relying on a pass.

## What we found

**A real merge bug.** In sbomasm 2.1.3, merging `@jest/expect` and `expect` at the same version dropped one package and turned a dependency into a self-reference. [Reproduce the collision](docs/sbomasm-namespace.md) or [read the upstream report](https://github.com/interlynk-io/sbomasm/issues/393).

**A controlled study.** On 150 held-out projects, RC7 detected all 11,883 labeled path changes across 2,000 mutations. It raised no false path alerts in 600 controls. The main limitation was review volume. Strict graph mode blocked 82 of 200 clean merges. [Read the study and its limits](docs/phase-15.md) or [recount the results](validation/phase15-replay.md).

## Project

[CLI](crates/sbomguard-cli/src/main.rs) · [Rust library](crates/sbomguard-core/src/lib.rs) · [Contributing](CONTRIBUTING.md) · [Report a problem](SECURITY.md) · [Citation](CITATION.cff)

`0.1.0-rc.7` is an unsigned evaluation candidate. [Release notes](CHANGELOG.md) · [MIT license](LICENSE)
