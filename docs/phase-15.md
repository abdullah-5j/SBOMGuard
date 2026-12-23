# Phase 15 · Can a frozen verifier generalize to unseen projects?

SBOMGuard RC7 detected all **11,883 labeled path changes** across 2,000 controlled mutations. None of the 600 path-negative controls produced a false path finding. The most important remaining limitation is review volume. Strict graph policy blocked 82 of the 200 clean unions.

[Read the four-page preprint](../paper/SBOMGuard-RC7.pdf) · [Replay instructions](../validation/phase15-replay.md) · [Public case ledger](../validation/phase15-cases.json) · [All results](../validation/phase15-results.json)

## Holdout design

We verified the archived RC7 executable and source hashes before selecting 150 projects. We excluded earlier project families, recorded source hashes and matching inventories. The cohort uses 40 Go, 40 Rust, 40 Python and 30 npm projects. Trivy produced 100 inventories, CycloneDX npm 30 and Syft 20. The 20 Syft metadata roots were isolated. The [input manifest](../validation/phase15-sources.json) records 166 excluded candidates. Branch URLs can change, and distinct projects can share dependencies.

The disjoint union of each pair preserves source occurrences and references under rewritten IDs. Each of 200 distinct cross-ecosystem pairs contributed ten changed graphs and three controls. Fifty projects appeared twice and 100 appeared three times. Two traversals agreed on each root's reachable versioned package URLs. Labels were locked before running RC7. A second build reproduced the label file byte for byte.

| Intervention | Outputs | Expected changed paths | Detected |
|---|---:|---:|---:|
| Remove incoming links | 400 | 937 | 937 |
| Remove the component too | 400 | 937 | 937 |
| Add a cross-module link | 600 | 4,206 | 4,206 |
| Combine a cut and a gain | 600 | 5,803 | 5,803 |
| **Total changed** | **2,000** | **11,883** | **11,883** |

All 8,381 gains and 3,502 losses had valid path evidence. No unsupported claims or invocation errors were recorded. Path precision and recall were both 100% in this experiment. This is controlled evidence on new projects. Phase 15 did not run new third-party merger outputs. See the [earlier real merger investigation](sbomasm-namespace.md).

## False matches and abstention

RC7 selected 1,004,421 of 1,040,364 source occurrences (96.55%). None of those assignments disagreed with the known placement. The 35,943 unassigned occurrences include 400 intentional removals. All 10,430 root and boundary checks agreed with the expected IDs. In the 200 controls with an indistinguishable extra copy, the verifier declined all 200 disputed placements. We count these as abstentions.

The locked scorer initially stopped on a contextual selection stored as a string pointer. An [adapter](../validation/phase15_rescore.py) resolves each pointer to its unique reported candidate. We preserved the original scorer, binary, labels and raw evidence. An [independent check](../validation/phase15_pointers.py) followed all 108 selected pointers directly in the merged documents and found no wrong placements.

## CI outcomes

| Policy | Changed blocked / 2,000 | Clean unions / 200 | Wrappers / 200 | Competing copies / 200 |
|---|---:|---:|---:|---:|
| Default, derived | 1,216 | 0 | 0 | 0 |
| Bare strict, derived | 2,000 | 200 | 200 | 200 |
| Graph, measured | 2,000 | 82 | 78 | 200 |
| Assembly, measured | 2,000 | 82 | 78 | 200 |

Graph and assembly invoked the same identity guard for the blocked controls. Every wrapper preserved the original lists, so there was no omitted empty list for assembly mode to tolerate. Default mode would have returned success for 784 changed documents marked Review. For CI, compare the cost of manual review against the changes your policy must block.

The run took 284.454 seconds for 5,200 CLI invocations at five concurrent workers. Median wall latency was 166.6 ms with a 433.7 ms 95th percentile. These are local Windows measurements including process startup and report output. They are workload-dependent.

## Limits

Each project was new to the recorded study families. Aliases, shared dependencies and generator conventions can recur. Selection required usable manifests and flat schema-valid graphs. There were no containers, real merger trials or tests of arbitrary metadata corruption in this holdout. Multiple interventions on related pairs are correlated. We cannot infer an industry-wide error rate from these counts. The results support a public evaluation release with explicit review policies.
