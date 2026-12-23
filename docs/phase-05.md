# Phase 05 | What the release candidate can detect

**SBOMGuard 0.1.0-rc.1** was evaluated on Windows x64 with Rust 1.100.1. The study has three separate parts. Captured tool outputs answer compatibility questions. Deliberately edited controls have known ground truth. Generated workloads measure speed and memory.

## Public input compatibility

Five release SBOMs, nine examples and four unsupported-version controls are pinned in [sources.json](../validation/sources.json). The [recorded results](../validation/results.json) include the input checks, controlled cases and all merger verdicts. Only URLs, digests and measurements are distributed for the external corpus.

| Source | Input documents | Occurrences |
|---|---:|---:|
| [Trivy v0.77.0](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0) | 1 | 464 |
| [cyclonedx-gomod v1.12.0](https://github.com/CycloneDX/cyclonedx-gomod/releases/tag/v1.12.0), Darwin amd64 | 1 | 488 |
| [cdxgen 11.7.0](https://github.com/CycloneDX/cdxgen/releases/tag/v11.7.0), [11.11.0](https://github.com/CycloneDX/cdxgen/releases/tag/v11.11.0) and [12.0.0](https://github.com/CycloneDX/cdxgen/releases/tag/v12.0.0) build SBOMs | 3 | 1,455 |
| [npm demos](https://github.com/CycloneDX/cyclonedx-node-npm/tree/d9be4d94e02492d072bbe92ac623328e857ea267/demo) | 4 | 21 |
| [Python snapshots](https://github.com/CycloneDX/cyclonedx-python/tree/180d13778276ce622deaff8145c4d0f54e2bfcbe/tests/_data/snapshots) | 5 | 11 |

All 14 CycloneDX 1.6 inputs passed the pinned Draft 7 schema check and inspection. The replay checks 2,439 occurrence pointers, raw names, versions, PURLs, local IDs and 6,114 declared dependency targets against the source JSON. Versions 1.3, 1.4, 1.5 and 1.7 were rejected with input error 2 as expected.

The original reader rejected three cdxgen releases that contained empty version strings. The [1.6 schema](https://github.com/CycloneDX/specification/blob/52dc6af1178c975df9b4e880ed34fee682daa7de/schema/bom-1.6.schema.json) specifies a maximum length and no minimum. The corrected reader preserves the value in `declared_version` and treats blank text as missing evidence. Two identities in each of those releases still need review.

## Labeled controls

For each 1.6 input, the harness adds an independent two-component companion graph with unique local IDs. It retains the original source root and all original components. For the 12 inputs having a declared dependency target, it also removes the first target, substitutes the companion leaf, or makes the reference dangling, in separate copies.

| Expected case | Trials | Correct specific outcome | Inconclusive Review | Wrong hard result |
|---|---:|---:|---:|---:|
| Preserved graph | 14 | 9 Pass | 5 | 0 |
| Deleted edge | 12 | 7 SG004 | 5 | 0 |
| Redirected edge | 12 | 7 SG005 | 5 | 0 |
| Dangling target | 12 | 12 SG002 | 0 | 0 |

**26 of 36 planted changes were specifically identified.** The other ten stopped at SG007 because one unresolved package suppresses the entire relationship comparison. The three cdxgen inputs and the npm integrity and local-dependency examples account for the five clean reviews. None of the 14 clean merges triggered a hard discrepancy. Under the default exit policy, ten changed cases exit 0. Strict policy blocks all 36 changed cases and also blocks five clean controls. These are counts on a deliberately selected corpus. They do not estimate production error rates.

## External merger experiment

Each pair ran through seven modes in both orders. The tools were [CycloneDX CLI 0.33.1](https://github.com/CycloneDX/cyclonedx-cli/releases/tag/v0.33.1) flat and hierarchical, [sbomasm 2.1.3](https://github.com/interlynk-io/sbomasm/releases/tag/v2.1.3) flat, hierarchical and assembly, and [cdx-ev 1.2.8](https://github.com/Festo-se/cyclonedx-editor-validator/releases/tag/1.2.8) flat and hierarchical.

| Pair | Pass | Inconsistent | Review | Schema-valid outputs |
|---|---:|---:|---:|---:|
| Trivy + cyclonedx-gomod | 6 | 8 | 0 | 14 / 14 |
| Trivy + cdxgen 12 build | 0 | 6 | 8 | 8 / 14 |
| npm dev demo + Python Poetry snapshot | 14 | 0 | 0 | 14 / 14 |
| **Total** | **20** | **14** | **8** | **36 / 42** |

All tools exited successfully. The six schema failures were sbomasm outputs for Trivy with cdxgen. The first schema errors were under `evidence.identity`. SBOMGuard separately flagged an inventory difference and unresolved identities. Schema validation is an independent study step.

For the Trivy and gomod pair, flat CycloneDX CLI output repeated 11 IDs in each order. Some sbomasm changes involved the same name and version with different Go platform qualifiers. For example, a dependency on `github.com/google/uuid` at `v1.6.0` acquired Darwin and amd64 qualifiers. SBOMGuard treats PURL qualifier changes as identity changes. This is a policy-sensitive difference. A maintainer should examine the intended aggregation semantics before filing a defect. The 14 inconsistent verdicts are observations under this policy.

## CLI performance

See [raw samples](../benchmarks/windows-x64.json) and the [benchmark method](../benchmarks/README.md). Input counts refer to the merged document. Verification reads both sources and that document. Times include process startup. Memory came from a separate sampled run.

| Workload | Merged nodes | Median ms | Peak MiB |
|---|---:|---:|---:|
| Binary trees | 1,000 | 92.8 | 12.93 |
| Binary trees | 5,000 | 289.8 | 40.75 |
| Binary trees | 10,000 | 524.3 | 74.34 |
| Binary trees | 20,000 | 595.9 | 141.30 |
| Extra forward links | 10,000 | 327.8 | 106.63 |
| One redirect | 10,000 | 382.9 | 74.05 |
| Repeated name, different versions | 1,000 | 79.0 | 12.93 |
| Repeated name, different versions | 5,000 | 303.9 | 40.34 |

An [earlier trial](../benchmarks/pre-index-trial.json) took 21,421.6 ms at 5,000 nodes in the repeated-name case. The old search considered every version sharing the name. The new lookup indexes known versions and keeps a fallback for unknown ones. The before trial used two measured runs and the candidate used seven. The timings varied substantially, so this comparison is exploratory. Components sharing both name and version can still require many comparisons.

## Release decision

Use this candidate for evaluation with human review. For blocking automation, use `--strict --json`, check `edges_checked`, and inspect both module skip reasons if module coverage is required. The highest-priority follow-up is to isolate ambiguous regions so unrelated declared links can still be checked. See [replay instructions](../validation/README.md) and [packaging instructions](../CONTRIBUTING.md#building-the-windows-archives).
