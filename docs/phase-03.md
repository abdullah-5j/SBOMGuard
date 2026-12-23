# Phase 03 | Which build did the merger keep?

Imagine two runtime builds that have the same name, version and package URL. One is a vendor rebuild. Their checksums differ. If the source has no checksum, how can we tell which one the API originally used?

## 1. Read the inputs

Open [A](../examples/phase03/a.json), [B](../examples/phase03/b.json) and [the merged file](../examples/phase03/merged.json). These are synthetic examples with placeholder digests. Both inputs use the ID `local`. In A it means the runtime. In B it means the helper. Inside A the API explicitly depends on the runtime.

From the workspace root in PowerShell, run the following commands.

```powershell
. ./scripts/Use-Rust.ps1
cargo run --locked -q -p sbomguard-cli -- inspect examples/phase03/a.json
cargo run --locked -q -p sbomguard-cli -- inspect examples/phase03/merged.json --json
```

The output contains two runtime entries, a helper and an API. Look at `nodes[0]` and `nodes[1]`. They have the same normalized PURL and different hashes. Look at `dependencies[0].depends_on[0]`. The ID is `runtime-a` and the pointer is `/dependencies/0/dependsOn/0`. That tells us what the merger wrote. The original input lacks the evidence to confirm that choice.

## 2. Compare the three files

```powershell
cargo run --locked -q -p sbomguard-cli -- verify examples/phase03/a.json examples/phase03/b.json examples/phase03/merged.json
```

Expect **Review** with **SG007**. Both `/components/0` and `/components/1` are compatible. The verifier withholds the entire edge comparison. Review exits with 0 under the existing policy. Check the verdict and `edges_checked` in the Rust API when a workflow requires a conclusive result.

Try a second experiment on a copy of A. Copy the complete `hashes` array from merged component 0 into its runtime and verify again. The expected verdict is **Pass**. Use component 1's hashes instead and the verifier reports **SG005** because the API points at the other build. All three files can be structurally valid in each experiment.

## 3. Follow a component through the code

1. [wire.rs](../crates/sbomguard-core/src/wire.rs) decodes the modeled fields with Serde. It accepts UTF-8 with an optional BOM, checks the format and spec version, and reports JSON paths for field errors. Omitted optional fields are allowed. Explicit nulls in modeled fields are rejected.
2. [document.rs](../crates/sbomguard-core/src/document.rs) walks the metadata component, top-level components, nested components and service trees. Each occurrence has a JSON pointer, optional parent pointer, optional local ID, and the original version and PURL. A parent describes containment. Only dependency declarations create edges.
3. Each document indexes its own IDs. `resolve` returns `Unknown`, `Unique` or `Ambiguous`. A missing ID leaves an inventory entry without a local reference. A reference to an unknown ID produces SG002. Duplicate IDs produce SG001 with every definition path. The parser retains both kinds of problem for inspection.
4. [identity.rs](../crates/sbomguard-core/src/identity.rs) builds a comparable package key. It includes kind, group, name, effective version, normalized PURL, CPE and sorted algorithm/digest pairs. The local ID and pointer stay outside that key.
5. [graph.rs](../crates/sbomguard-core/src/graph.rs) finds candidate output entries. [lib.rs](../crates/sbomguard-core/src/lib.rs) compares declared links once references and identities resolve. It checks `provides` independently of `dependsOn`. A change to a provides link produces SG011.

## 4. Understand the matching policy

| Evidence | How SBOMGuard uses it |
|---|---|
| Package URL | The [packageurl crate](https://docs.rs/packageurl/0.7.1/packageurl/) parses and normalizes it. Qualifiers and subpaths matter. The original spelling is available as `raw_purl`. |
| Version | If one of the component or URL versions is omitted, the other supplies the effective value. Disagreement triggers review. Version comparisons use exact strings. |
| Hashes | Hex case and order are normalized. Different values for the same algorithm distinguish builds. Contradictory declarations within one component or mismatched fixed digest lengths require review. SBOMGuard reads declarations only. |
| Sparse evidence | A name or unversioned PURL alone requires review. A compatible but incomplete match also requires review, even when only one candidate remains. |
| Repetition | Repeated keys within a source or excess exact copies in the output require review. The same key shared once by each source can be consolidated. An extra compatible build can make even an exact match uncertain. |
| No compatible candidate | SG003 identifies a missing expected package. |

These are project policies. The [CycloneDX 1.6 JSON reference](https://cyclonedx.org/docs/1.6/json/) describes the source format. A checksum match here compares two declarations. It cannot authenticate artifacts.

## 5. Use the Rust API

```rust
use sbomguard_core::{Document, Resolution, verify_documents};

fn examine(a: &str, b: &str, merged: &str) -> Result<(), String> {
    let source = Document::parse(a)?;
    if let Resolution::Unique(node) = source.resolve("local") {
        println!("{} {}", node.pointer, node.package);
    }
    let report = verify_documents(&source, &Document::parse(b)?, &Document::parse(merged)?)?;
    println!("{:?}, edges checked = {}", report.verdict(), report.edges_checked);
    Ok(())
}
```

The caller supplies file context. Pointers are relative to each document. `Document::dependencies()` keeps omitted lists distinct from explicit empty lists. During verification both contribute zero declared edges. Additional disconnected output inventory is generally outside the comparison. Identical shared keys are compared at package level, so per-instance attribution can remain unknown.

## 6. Reproduce the checks

```powershell
cargo test --locked -p sbomguard-core --test phase03
./scripts/check.ps1
```

The [Phase 03 tests](../crates/sbomguard-core/tests/phase03.rs) exercise ambiguous builds, reordered qualifiers, local ID reuse, nested services, missing fields, malformed data and relationship handling. The [CLI tests](../crates/sbomguard-cli/tests/cli.rs) run the example above.

In a separate manual compatibility check, 11 [CycloneDX Python library snapshots](https://github.com/CycloneDX/cyclonedx-python-lib/tree/722853297a80233bb35fe0fb0c4c1ca0dde53cd3/tests/_data/snapshots) yielded 43 occurrences. Each pointer resolved to the same name, local ID and original PURL as the source JSON. These upstream fixtures are external to the offline test suite. The three synthetic examples also passed a separate check against the [pinned 1.6 schema](https://github.com/CycloneDX/specification/blob/52dc6af1178c975df9b4e880ed34fee682daa7de/schema/bom-1.6.schema.json).

## Current scope

The reader projects inventory and explicit relationships from CycloneDX 1.6 JSON. It ignores unrelated fields, including licenses, vulnerability records and formulation. It treats CPE as an opaque string. It does not perform full schema validation, evaluate external documents, or cover XML, SPDX or other CycloneDX versions. The inspection JSON is diagnostic output and cannot reconstruct the original BOM.
