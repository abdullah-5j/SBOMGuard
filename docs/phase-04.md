# Phase 04 | Proving what changed in a merge

> Historical report version 1. See [Phase 06](phase-06.md) for partial comparisons, module coverage and report version 2.

A merger can preserve every direct package relationship while moving a dependency from one module to another. This walkthrough shows how to reproduce that case and how to trace a separate, captured redirect.

## 1. Reproduce the module change

Run these commands from the workspace root in PowerShell. The build and verification run locally.

```powershell
. ./scripts/Use-Rust.ps1
$files = @("examples/phase04/a.json", "examples/phase04/b.json", "examples/phase04/merged.json")
cargo run -q --locked -p sbomguard-cli -- verify @files
cargo run -q --locked -p sbomguard-cli -- verify @files --html | Set-Content report.html -Encoding utf8
cargo run -q --locked -p sbomguard-cli -- verify @files --json | Set-Content report.json -Encoding utf8
```

Open the HTML in a browser. Expand **Inspect definitions and references** to find the exact JSON pointers. The report includes paths, component names, local IDs and package metadata. Check these before sharing a report. Use a different output file from all three inputs.

The [checkout source](../examples/phase04/a.json) and [catalog source](../examples/phase04/b.json) each have a transport library with the local ID `tx`. Checkout uses that library to reach the receipt component. Catalog has no route to it. The [synthetic merge](../examples/phase04/merged.json) keeps two transport copies but attaches the final link to the other copy.

| Module | Source path | Merged path | Finding |
|---|---|---|---|
| Checkout | checkout → tx → receipt | checkout → tx-1 | SG009 lost reach |
| Catalog | catalog → tx | catalog → tx-2 → receipt | SG008 new reach |

At package level all three links survive. At occurrence level the ownership changes. This is a **Review** because a maintainer needs to decide whether isolation matters for the product. All three examples passed a separate check against the [pinned CycloneDX 1.6 schema](https://github.com/CycloneDX/specification/blob/52dc6af1178c975df9b4e880ed34fee682daa7de/schema/bom-1.6.schema.json).

For a clean control, use a copy of the merged file. Give the row with `ref` equal to `tx-1` the target list `["receipt"]` and the row for `tx-2` an empty target list. Both reviews disappear. The [automated tests](../crates/sbomguard-core/tests/phase04.rs) verify this change in memory.

## 2. Trace a redirect in a captured merger output

```powershell
$case = @("tests/fixtures/inputs/reuse-id/a.cdx.json", "tests/fixtures/inputs/reuse-id/b.cdx.json", "tests/fixtures/out/reuse-id/asm-flat-ab.json")
cargo run -q --locked -p sbomguard-cli -- verify @case --json | Set-Content redirect.json -Encoding utf8
$LASTEXITCODE
$report = Get-Content -Raw redirect.json | ConvertFrom-Json
$report.findings[0].before[0].to
$report.findings[0].after[0].to
```

Expect exit code **1**. Both target references are at `/dependencies/0/dependsOn/0`. In [source A](../tests/fixtures/inputs/reuse-id/a.cdx.json) this ID resolves to util-a. In the [captured sbomasm output](../tests/fixtures/out/reuse-id/asm-flat-ab.json) it resolves to util-b. The two files have different ID namespaces. Use each endpoint's `definition` pointer to read the component behind the ID.

SG005 pairs one lost edge and one added edge from the same package. The confidence is **inferred** because the files establish the differences but cannot establish the merger's intent. If several substitutions are possible the report lists individual additions and losses.

## 3. Read the algorithm

1. [graph.rs](../crates/sbomguard-core/src/graph.rs) resolves each declaration in its own document. Every hop retains both endpoint definitions and both references. Components and services share that document's ID index.
2. [reconcile.rs](../crates/sbomguard-core/src/reconcile.rs) groups source occurrences by normalized package identity. Each mapping lists source locations, output candidates, a status and a reason. A shared key can represent several copies. SBOMGuard avoids guessing a one-to-one assignment.
3. Compare the union of both source relationship sets with the merged set. Group by relationship type and the two package keys. Keep all declarations behind each key, including declarations from both inputs. A new product-to-module or distinct module-to-module dependency is marked exempt. Existing source links remain required. Self-links and `provides` never receive this exemption.
4. If the direct comparison is clean, walk `dependsOn` from each source root and its unique output occurrence. Breadth-first search follows local IDs, stops at module roots, and records one predecessor per visited ID. Cycles terminate. Sorted local IDs break equal-distance ties. Compare the distinct reachable package sets, excluding the starting root. Reconstruct one shortest route on the side where the path exists.
5. [report.rs](../crates/sbomguard-core/src/report.rs) carries this evidence to the terminal, JSON and self-contained HTML renderers. The compact Rust functions `verify` and `verify_documents` use the same engine. Call `reconcile` or `reconcile_documents` for the full result.

## 4. Interpret JSON report version 1

| Field | Meaning |
|---|---|
| `report_version`, `verdict`, `edges_checked` | Format version, research verdict and whether a direct comparison ran |
| `documents` | CLI input paths keyed by `source_a`, `source_b` and `merged`. These roles follow argument order. |
| `mappings` | Each source package key with its occurrences and candidates. Status is exact, shared, ambiguous, missing or blocked. |
| `relationships` | One row per package-level relationship with before and after lists. Changes are preserved, lost, added or exempt. Null means withheld. An empty array means comparison ran on zero declared links. |
| `modules` | Source role, root locations, reachable package counts and any reason for skipping. Look up by role, since module order follows root identity. |
| `findings` | Code, level, confidence, reason, kind, details, optional zero-based mapping index or module role, and before/after evidence. |
| `strict`, `exit_code` | CLI policy and resulting process status |

Each link names a document and a relation. Its `from` and `to` include `name`, `bom_ref`, `definition` and `reference`. Pointers are relative to that document. For SG008 and SG009 the populated side contains the ordered path. Direct changes list the underlying declarations. SG001 and SG002 point directly into the merged document through `details.paths` or `details.path`. SG003 and SG007 refer to a mapping.

| Code | Meaning | Level |
|---|---|---|
| SG001 / SG002 | Duplicate output definition / dangling reference | Error |
| SG003 | Missing source identity | Error |
| SG004 / SG005 / SG006 | Lost dependency / inferred redirect / added dependency | Error |
| SG007 | Unresolved identity with candidate locations | Review |
| SG008 / SG009 | A module gained / lost a reachable package | Review |
| SG011 | Added or lost provides link | Error |

## 5. Choose an exit policy

```powershell
cargo run -q --locked -p sbomguard-cli -- verify @files --strict --json
$LASTEXITCODE
```

Default exits are 0 for Pass or Review, 1 for Inconsistent and 2 for an input or usage error. Strict mode also returns 1 for Review. It preserves the research verdict. Input errors go to stderr. Select either `--json` or `--html`, or omit both for text.

A pass covers the checks that ran. Invalid source references prevent a comparison. Duplicate or unresolved output references and ambiguous identities withhold direct checks. Direct discrepancies suppress secondary module findings. Missing roots, missing root IDs and nonunique root assignments can skip individual module checks. Strict mode alone does not require every module to be checkable. A workflow that requires complete coverage should also require `edges_checked` and null `skipped_reason` for both modules.

Only declared, document-local CycloneDX 1.6 JSON relationships are compared. No runtime behavior, artifact integrity, exploitability or merger intent is inferred from reachability. Synthetic examples demonstrate behavior. The frozen outputs document specific historical tool versions and modes.
