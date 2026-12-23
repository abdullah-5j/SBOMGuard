<h1 align="center"><img src=".github/sbomguard.png" width="216" alt="SBOMGuard"></h1>

<p align="center"><strong>Did your SBOM merge change which application depends on a package?</strong></p>

<p align="center">
  <a href="#try-it">Try it</a> ·
  <a href="#the-package-that-depended-on-itself">The sbomasm bug</a> ·
  <a href="#check-your-own-merge">CLI guide</a> ·
  <a href="examples/README.md">Examples</a> ·
  <a href="docs/README.md">Research</a> ·
  <a href="paper/SBOMGuard-RC7.pdf">Paper (PDF)</a>
</p>

SBOMGuard compares two software bills of materials (SBOMs) with their merged output. It follows dependencies from each application and points to the JSON entries where packages disappeared or paths changed. The Rust CLI runs locally on CycloneDX 1.6 JSON.

## Which team gets the security alert?

Suppose an advisory comes in for `receipt`. Looking at the merged SBOM, you'd send it to the catalog team.

```text
Before the merge                      After the merge

checkout → transport → receipt        checkout → transport
catalog  → transport                  catalog  → transport → receipt
```

Every package survived. But the link to `receipt` moved to the wrong copy of `transport`. That's how the checkout team could miss the alert.

## Try it

Run that example with [stable Rust and Cargo](https://rustup.rs/).

```sh
git clone https://github.com/abdullah-5j/SBOMGuard.git
cd SBOMGuard
cargo run --locked -q -p sbomguard-cli -- verify examples/phase04/a.json examples/phase04/b.json examples/phase04/merged.json
```

An excerpt from the report shows why counting links misses the change.

```text
Review | 2 finding(s)
SG008  catalog@1 now reaches receipt@1
SG009  checkout@1 no longer reaches receipt@1
Declared links | 3 preserved, 0 lost, 0 added, 0 exempt
```

Compare [checkout's dependency list](examples/phase04/a.json) with `/dependencies/3/dependsOn/0` in the [merged file](examples/phase04/merged.json). The reference to `receipt` now belongs to `tx-2`, the copy used by `catalog`.

## The package that depended on itself

While testing sbomasm 2.1.3, I found this loop. You can [reproduce it](docs/sbomasm-namespace.md) with two npm packages at the same version.

```text
Source          a → @jest/expect → expect
Merged          a → @jest/expect → @jest/expect
With the patch  a → @jest/expect → expect
```

I swapped the two components in the input and left the dependency untouched. This time `expect` survived and `@jest/expect` disappeared.

I traced it to the [component lookup](https://github.com/interlynk-io/sbomasm/blob/ec861eedc240d4292e5d7929403499d318be4631/pkg/assemble/cdx/uniq_comp_service.go#L49-L76). Both packages had the same type, name and version. Whichever came first got both references.

I reported [issue #393](https://github.com/interlynk-io/sbomasm/issues/393) and added CycloneDX `group` to the key [as Vivek suggested](https://github.com/interlynk-io/sbomasm/issues/393#issuecomment-7998735483). When `group` is missing, the patch reads the scope from the npm package URL. A regression test caught a second place where the `--primary` filter dropped a distinct group. I submitted both fixes in [PR #394](https://github.com/interlynk-io/sbomasm/pull/394).

On that flat merge, SBOMGuard went from `Inconsistent | 3 finding(s)` to `Pass | 0 finding(s)`. The full Go suite passed with race detection. I also reran **342 merges**.

- **42 controlled merges** across flat, assembly and hierarchical modes. All 24 cases that [previously lost a package](validation/phase14-namespace.json) kept both. The 18 controls were unchanged.
- **300 real-world merges** across 100 SBOMs. All 102 affected outputs across 17 npm projects recovered the original dependency. The other 198 kept the same component and dependency lists.

The [separate duplicate-reference issue](https://github.com/interlynk-io/sbomasm/issues/389) still reproduced in hierarchical mode.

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

## Why a clean merge can still need review

In a separate study on 150 held-out projects, RC7 detected all 11,883 labeled path changes across 2,000 controlled mutations. It raised no false path alerts in 600 controls.

Yet `--strict=graph` blocked **82 of 200 clean merges**. Even when paths agree, SBOMGuard can be unsure which copy came from which input. That uncertainty can trigger a review. [Read the study](docs/phase-15.md) or [recount the results](validation/phase15-replay.md).

## Project

[CLI](crates/sbomguard-cli/src/main.rs) · [Rust library](crates/sbomguard-core/src/lib.rs) · [Contributing](CONTRIBUTING.md) · [Report a problem](SECURITY.md) · [Citation](CITATION.cff)

`0.1.0-rc.7` is an unsigned evaluation candidate. [Release notes](CHANGELOG.md) · [MIT license](LICENSE)
