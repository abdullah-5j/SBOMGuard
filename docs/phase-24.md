# When two copies can stay unassigned

RC9 missed five gains in three files from the [250-project study](phase-23.md). RC10 recovered the five gains without changing any component mapping across 20,066 paired runs. The three corrected reports all involved the same Python inventory. The remaining 20,063 core reports were byte-identical. CI exit decisions were compared separately.

[Case ledger](../validation/phase24-cases.csv) · [Results](../validation/phase24-results.json) · [Regression tests](../crates/sbomguard-core/tests/phase24.rs)

## Why the isolated root mattered

The Syft inventory for `HybridRobotics/supermimic` contains two declarations of `warp-lang@1.19.0`. The two local references differ. Both parents point to both copies, and both copies point to the same NumPy declaration.

```text
mjlab          → warp-lang [1], warp-lang [2]
mujoco-warp    → warp-lang [1], warp-lang [2]
warp-lang [1]  → numpy
warp-lang [2]  → numpy
```

The original file root had no declared links. A controlled merge added a root version and a dependency into the other project. RC9 required unique occurrences throughout the isolated inventory before using the enriched root as a comparison boundary. The repeated library prevented that comparison.

RC10 [checks each copy locally](../crates/sbomguard-core/src/copies.rs). It requires the same versioned PyPI library key, raw package URL, declared version, containment parent, field presence and incoming and outgoing references, including `provides`. It refuses disconnected copies, links between copies and asymmetric declarations. Because every permutation preserves the declarations, the comparison can use their count and common declaration. It never selects a build from the dependency edges.

The isolated-root check still requires the original inventory, internal links and peer boundary to survive. The new links must lead to reachable peer coordinates. The additional evidence establishes a declaration boundary only. SG007 and the Review verdict remain visible.

## Replay results

Both cores processed the same 14,366 historical triples and 5,700 Phase 23 triples. We checked input hashes against the earlier studies. The [paired runner](../validation/phase24_compare.rs) compared serialized reports and, whenever a report differed, required identical mappings. The three corrected reports changed only module evidence and findings. The path scorer rechecked their witnesses, endpoint pointers and root evidence against the original JSON.

| Labeled set | RC9 detections | RC10 detections | Expected |
| --- | ---: | ---: | ---: |
| Phase 15 mutations | 11,883 | 11,883 | 11,883 |
| Phase 23 mutations | 11,177 | 11,182 | 11,182 |
| Phase 23 merger outputs | 30 | 30 | 30 |

RC10 matched every labeled event by source, direction and versioned PURL. There were no extra path events in these labeled sets or their controls. The five restored gains came from pairs 22, 68 and 110. Both graph policies had blocked these files in RC9, so their improved diagnoses did not change the exits.

In Phase 23 the 1,216,392 controlled assignments still had zero wrong destinations. All 561,790 real-output assignments agreed with the independent component signatures. The latter check cannot prove build identity. No assignment was introduced in the 300 competing-copy controls.

## What changed in CI

| Policy | RC9 blocks | RC10 blocks | Fewer blocks |
| --- | ---: | ---: | ---: |
| Default | 5,823 | 5,823 | 0 |
| `--strict` | 18,926 | 18,926 | 0 |
| `--strict=graph` | 17,820 | 17,814 | 6 |
| `--strict=assembly` | 14,909 | 14,108 | 801 |

The six graph cases are included in the 801 assembly cases. They comprise three clean unions and three unchanged wrappers. Both policies now allow all 300 clean unions and all 300 wrapper controls in Phase 23. They still block all 3,000 mutations and all 300 competing-copy controls.

Of the 801 assembly changes, nine use interchangeable Python declarations. The other 792 involve flat outputs with an extra metadata application that has no local reference. Assembly mode allows that metadata only when it is distinct, versioned and unconnected, all original components and dependency rows survive, and all nonempty links and provisions agree. An empty leaf list can lose its field. Removing the row itself fails this flat check.

On the 1,800 real merger outputs, assembly blocks fell from 1,063 to 760. All 300 CycloneDX CLI flat outputs and three hierarchical outputs gained relief. The remaining blocks comprise 600 cdx-ev outputs and 160 sbomasm outputs. Strict graph mode still blocks 1,796 real outputs. A preserved set of reachable PURLs alone does not establish identical dependency declarations. In particular, an added dependency between the two application roots still blocks both graph policies.

### Challenging the exceptions

An independent JSON comparison checked every newly allowed output against both source documents. We then removed one original dependency from each of the 801 cases. Every altered file failed both graph policies. Adding a cross-root dependency also failed in all 792 flat cases. Removing a reference to just one Python copy blocked all 18 asymmetric variants and withheld the isolated-root claim in six further probes. These [1,617 additional checks](../validation/phase24-guards.json) are separate from the 20,066 paired cases.

## Why twelve package URL variants disappeared

All twelve observations came from `daimon3332/address` paired with two other projects in two sbomasm modes. Each run lost three distinct declared coordinates. For `@emnapi/core@1.11.1` and `@emnapi/runtime@1.11.1`, the unqualified PURL survived. For `semver@7.8.5`, the PURL with a `download_url` survived.

We reran the 22 affected outputs from Phase 23 with both input orders against sbomasm 2.1.3 and the local combined build prepared for [PR #394](https://github.com/interlynk-io/sbomasm/pull/394). The release reproduced the losses. The combined build retained all coordinates and produced no path changes across its 44 runs. [Paired merger records](../validation/phase24-qualifiers.json)

We then isolated the three URLs in [48 small order tests](../validation/phase24-order.json). Reversing the two component declarations changed which URL survived in all 12 differing-URL release cases. The first declaration won each time. The combined build preserved both URLs in all 12 cases. Both builds retained one distinct coordinate on the 24 equal-URL controls.

These results support keeping qualifiers in SBOMGuard's comparison key. The observations establish a loss of recorded location information or a declared coordinate. They cannot establish that the files served by different registries had different contents. The combined build is a local comparison, and the release results apply only to the tested version.

## Recount and limitations

Run `python -B validation/audit24.py` with Python 3.11 or later for the offline ledger recount. Run `cargo test --locked -p sbomguard-core --test phase24` for the portable regression tests. A full replay also requires the archived input triples and both source snapshots.

RC10 was developed using the RC9 misses. These are regression results on known data. The runs include repeated projects, merger versions and both orders. They do not constitute a new holdout, and the unlabeled historical cases cannot establish a population false-match rate.
