# Phase 02 | How to read the first SBOMGuard regression

> This walkthrough describes the original Phase 02 implementation. See [Phase 03](phase-03.md) for the current parser, matching rules and CLI.

A regression test remembers a behavior we care about. For an inconsistent inventory, a passing test means the checker found the expected inconsistency. A checker that accepts everything must fail the suite.

## 1. Find the workspace

Start at [Cargo.toml](../Cargo.toml). A Rust package is organized around a crate, the unit the compiler builds. The workspace groups our library and command-line program so both share a dependency lockfile and one test command. The arrows show which part calls which.

    sbomguard (CLI) → sbomguard_core::verify → Graph::parse
                                           → compare relationships
                                           → Report

The core has no file I/O. It accepts three JSON strings and returns a structured report or an input error. The CLI reads files and turns that result into terminal output. Keeping them separate lets a future Python interface call the same checks.

On the original Windows machine, open PowerShell in the SBOMGuard folder and run these commands.

```powershell
. ./scripts/Use-Rust.ps1
rustc --version
cargo --version
cargo test --workspace --locked
```

The space after the first dot matters. PowerShell loads the helper into this terminal session. Cargo reads the pinned dependencies in Cargo.lock. The first run on another computer needs an installed stable Rust toolchain and a connection to download dependencies.

## 2. Draw the two original relationships

Open [A](../tests/fixtures/inputs/reuse-id/a.cdx.json) and [B](../tests/fixtures/inputs/reuse-id/b.cdx.json). Read components first, then dependencies. A component's bom-ref is a local label. A dependency record's ref identifies the source of an arrow. Each item in dependsOn identifies one destination.

| File | Source | Destination ID | Destination name |
|---|---|---|---|
| A | feature-a | dep | util-a |
| B | feature-b | dep | util-b |

A dictionary shared by both files could overwrite the first meaning of dep. The [reader](../crates/sbomguard-core/src/document.rs) creates one Graph per document. It walks nested components and records the location of every identifier. This preserves both meanings until the checker resolves the links.

## 3. Inspect the actual merger output

Open [sbomasm flat, A first](../tests/fixtures/out/reuse-id/asm-flat-ab.json). Both utilities are present. Under dependencies, both features point to util-b. Open [the reverse order](../tests/fixtures/out/reuse-id/asm-flat-ba.json) to see both features point to util-a.

Two different experiments matter here.

- Reverse inputs to a merger. Its output may change. Each saved order has its own expected target.
- Reverse the two baseline arguments to SBOMGuard while keeping one output fixed. The entire report should remain identical. The regression test checks both argument orders.

## 4. Follow verification in Rust

In [lib.rs](../crates/sbomguard-core/src/lib.rs), find verify. It parses the sources and the merged document. Duplicate definitions or missing references in a baseline cause an input error. In the output they cause findings, and edge comparison stops to avoid inventing matches.

For the flat example, look at the two sets of edges.

    Expected only    feature-a → util-a
    Observed only    feature-a → util-b

When one source loses exactly one destination and gains exactly one, the study reports SG005. Multiple changes are reported separately to avoid guessing which one replaced which. The checker ignores newly introduced product-root links and connections between module roots under the study's policy. If there are no direct inconsistencies, it checks whether a module can now reach an additional downstream package. That may be an intentional merge policy.

| Code | What the checker found |
|---|---|
| SG001 | More than one definition for a local ID |
| SG002 | A dependency refers to an undefined ID |
| SG003 | An expected component is absent |
| SG004 | An expected direct link is absent |
| SG005 | A single destination appears to have changed |
| SG006 | An extra direct link appeared |
| SG008 | A module can reach a new downstream package, requiring review |

SG007 is reserved for future identity ambiguity handling. The first version does not infer arbitrary build identities.

## 5. Run a single test

```powershell
cargo test --locked -p sbomguard-core --test regression reuse_id::asm_flat::ab -- --exact
```

Expect one passing test. Read [regression.rs](../crates/sbomguard-core/tests/regression.rs). The scenario macro creates a group for each pair of inputs. The orders macro makes two named tests per mode. The check function contains independent expectations, including the exact source, old target and new target for this example. The CLI tests also check the actual code printed.

## 6. Try the command yourself

```powershell
$a = 'tests/fixtures/inputs/reuse-id/a.cdx.json'
$b = 'tests/fixtures/inputs/reuse-id/b.cdx.json'
cargo run --quiet --locked -p sbomguard-cli -- verify $a $b tests/fixtures/out/reuse-id/asm-flat-ab.json
$LASTEXITCODE
cargo run --quiet --locked -p sbomguard-cli -- verify $a $b tests/fixtures/out/reuse-id/cdx-hier-ab.json
$LASTEXITCODE
```

The first command prints Inconsistent and SG005, then returns 1. The second prints Pass and returns 0. The input files are identical for both examples. Only the merger output changes.

## 7. Understand the safety net

[Behavior tests](../crates/sbomguard-core/tests/behavior.rs) construct a clean merge in memory for each pair. They keep separate copies of each module and prefix every local ID and every reference with the module's name. Other tests deliberately change a relationship in memory. The original JSON stays untouched.

One early failure involved all eight review outcomes. The findings were correct, but the order changed when the baseline arguments were reversed. Sorting the source roots before walking them made the output reproducible. The equality assertion remains in place to catch a recurrence.

## 8. Know where Phase 02 ends

Run the full checks with `./scripts/check.ps1`. The [workflow](../.github/workflows/ci.yml) is ready for Windows and Linux on GitHub after publishing. A local test replays frozen data. It does not install the historical mergers or check whether new releases have fixed earlier behavior.

The next engineering step is broadening the reader with documented support for optional fields, source locations for each edge and explicit uncertainty when instances cannot be matched. Keep the saved regression expectations in place while doing that.
