# Phase 10 · Provenance-aware reachability

**RC4 identified 7,678 of 7,678 audited changes to root reachability, up from 624 in RC3.** That is a gain of 7,054 observations, or 91.9 percentage points. The same 308 outputs informed development. This is a regression result on a known corpus. It does not estimate accuracy on unseen projects or verify which binaries a project actually installed.

## What changed

A source root can lose its build identity in a merge while retaining an unambiguous place in the declared graph. For example, two inventories may both have a file called `packages.lock`. Combining these records can expose dependencies from one module to the other. RC3 often withheld both module checks at the first unresolved component.

RC4 preserves exact, contextual, shared and supplied component assignments. It keeps the original direct comparison and the full module check. It adds a narrower comparison for unresolved identities in the [provenance module](../crates/sbomguard-core/src/provenance.rs).

1. Withhold the additional comparison if any output reference is dangling or duplicated. Require both metadata roots to have local IDs and each normalized root key to have exactly one unchanged output occurrence, one input occurrence and no compatible competitor. A unique source directory label can locate an inventory root. It cannot establish build identity.
2. For a skipped module, follow document-local `dependsOn` edges. Stop at the other merged root. Retain a shortest witness per destination, including intermediate files and build candidates that cannot be assigned across documents. Cycles terminate on visited local IDs. The `provides` relation never extends these routes.
3. Compare versioned PURLs declared in the input union and still present in the output, excluding contradictory evidence. Collapse multiple builds of a coordinate for this comparison alone. If an identifier disappears entirely, this check does not infer that its route disappeared.
4. Report inferred gains and losses as SG008 and SG009 at Review level. Where available, include a path from the other original source to the same coordinate. This corroborates where the URL was reachable before merging. It cannot prove byte equality or the merger's intent.
5. Compare previously skipped direct relationships as sets of eligible PURL pairs. Expose the observed deltas separately without upgrading unresolved build-level links or changing their coverage.

## Example

From the source tree run the following command. The Windows package also supports `.\\sbomguard.exe verify` with the same arguments.

```powershell
$files = @("examples/phase10/a.json", "examples/phase10/b.json", "examples/phase10/merged.json")
cargo run --locked -q -p sbomguard-cli -- verify @files --html | Set-Content -Encoding utf8 paths.html
```

Portal originally reached layout. Worker originally reached queue. A single shared file now gives both roots a route to both packages. RC4 explains the two gains and retains the three SG007 warnings. Review still exits 0 by default and 1 with `--strict`.

### JSON version 4

- `modules[].provenance` records a supplementary comparison when one ran. It gives the merged anchor, the other root's boundary pointer and scoped PURL counts. The existing `skipped_reason` still explains why full build-level comparison was unavailable.
- `findings[].other_source_path` is optional. Each hop carries its role, local references, definition pointers and declaration pointers. The existing before and after paths still belong to the affected module.
- `coordinate_changes[]` contains PURL pairs, direction and one witness for skipped direct links. These observations are separate from SG004, SG005 and SG006. Use the full reconciliation API or JSON report for this evidence.

## Paired real-output replay

The [runner](../validation/phase10.py) verifies all 23 input hashes, the original baseline hash and all 308 captured output hashes. Both executables read the same files without hints. No merger was rerun. The [Phase 09 audit](phase-09.md) reconstructs destinations through breadth-first traversal and an independent closure calculation. Each scored change requires the right source role, direction, versioned package URL and a valid path. The runner additionally checks every other-source witness against raw declarations.

| Source group | Runs | Graphs with uniquely resolved references | Changed graphs | RC3 hits | RC4 hits | Audited changes |
|---|---:|---:|---:|---:|---:|---:|
| npm including cdxgen | 42 | 30 | 20 | 0 | 1,048 | 1,048 |
| Python | 28 | 24 | 18 | 0 | 798 | 798 |
| Go | 42 | 34 | 24 | 192 | 2,448 | 2,448 |
| Rust | 28 | 24 | 20 | 0 | 2,784 | 2,784 |
| Containers | 28 | 22 | 16 | 432 | 600 | 600 |
| Mixed pairs | 140 | 140 | 0 | 0 | 0 | 0 |
| **Total** | **308** | **274** | **98** | **624** | **7,678** | **7,678** |

- All 98 affected outputs had every audited destination identified. RC3 identified at least one in 24. All 7,646 gains had a supporting path to the same PURL in the other source. The 32 losses were confined to four schema-invalid outputs.
- All 28 missing direct PURL links across those four outputs appeared as supplemental evidence. None qualified as a confirmed build-level loss. The other 270 scorable outputs passed schema validation. Their 7,646 changes were all identified.
- The 34 outputs with duplicate IDs stayed outside path scoring. The 176 scorable outputs with unchanged reachability had no spurious path findings. No path finding fell outside the audited set. The original 53,998 mapping records, build-level coverage, skipped links, non-path findings and verdicts were identical across releases.
- These are repeated observations across tools, modes and input order. The 7,678 observations collapse to 951 distinct combinations of source, direction and destination. The study counts declared graph differences, including intentional aggregation. It cannot determine product defects or runtime changes.

## Mutation and false-match checks

The [paired control ledger](../validation/phase10-controls.json) covers all 1,000 changes, 100 clean controls and 200 ambiguity probes. Every generated output digest and baseline trial matched Phase 08. Both versions detected all 300 deletions, 300 redirects, 300 dangling references and 100 redirects to alternate builds. All 100 controls passed. Both left all 200 indistinguishable targets unresolved, including 100 redirects that could not be confirmed.

No wrong assignments were observed among 63,162 decisions, which repeat 5,742 known placements. The [separate audit](../validation/phase10-audit.json) verified the edits and 50 additional clean two-inventory unions. All 50 passed with zero wrong individual selections. These labeled tests cover assignment accuracy. Real merger outputs have no independent build-provenance manifest, so their unchanged mapping records establish consistency with RC3 only.

The [Rust tests](../crates/sbomguard-core/tests/phase10.rs) also exercise 256 edge combinations on a five-node graph against an independently computed transitive closure, plus conflicting and repeated roots, missing evidence, cycles, duplicate builds, broken IDs, role reversal and boundaries.

See the [merged-output ledger](../validation/phase10-mergers.json) and [replay commands](../validation/README.md#phase-10-paired-replay). An unseen, independently labeled corpus is the next test of generalization.
