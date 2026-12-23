# Phase 13 · Cross-ecosystem generalization and strict CI

**Both versions detected every one of the 120 measured path losses on 699 comparable real merger outputs. Controlled recall fell to 91.28% on these new projects.** RC6 offers an opt-in graph policy that reduced clean-control blocks from 50 to 30. It still blocked every real output. The false-match checks found zero wrong explicit placements in the controls.

[Protocol](../validation/phase13-plan.md) · [RC5 freeze](../validation/phase13-freeze.json) · [RC6 freeze](../validation/phase13-candidate.json) · [Cohort](../validation/phase13-sources.json) · [Independent labels](../validation/phase13-labels.json) · [Results](../validation/phase13-results.json) · [Case ledger](../validation/phase13-cases.json) · [Replay](../validation/phase13-replay.md)

## Study design

The frozen RC5 executable and 27 workspace files matched the release archive. We froze RC6 before scoring. We screened the ordered candidates without verifier feedback and recorded 42 exclusions, including missing project files, size limits and unavailable Java inventory data. The 100 accepted SBOMs had new project or image families, document hashes and recorded artifact hashes compared with the earlier manifests. Common packages and base layers can recur.

| Ecosystem | Generator and number of inventories | Component occurrences | Declared links |
|---|---|---:|---:|
| npm | CycloneDX npm 4.1.1 × 20 | 12,778 | 26,754 |
| Python | Syft 1.29.0 × 10 and Trivy 0.70.0 × 10 | 1,134 | 1,910 |
| Go | Trivy × 20 | 2,646 | 2,685 |
| Rust | Syft × 10 and Trivy × 10 | 5,208 | 12,655 |
| Linux containers | Trivy × 20 | 2,486 | 5,886 |
| Total | 100 inventories | 24,252 | 49,890 |

We used CycloneDX 1.6 JSON, five disjoint pairs per ecosystem combination and one pair per project. Each pair ran through CycloneDX CLI 0.33.1, sbomasm 2.1.3 and cdx-ev 1.2.8 across seven modes in both orders. After an interruption we verified 210 checkpointed outputs and reran incomplete attempts. We kept every completed result. No workload was launched from the studied inventories.

Python readers independently computed the reachable versioned PURL set per root, stopping at the peer root. A second fixed-point traversal checked each set. The two methods share parsing and root assumptions. We locked the expected results before invoking either candidate on this cohort. An exact hit needs an SG008 gain or SG009 loss with the correct source role, direction, versioned PURL and a valid path through the raw references. Each output and role count a destination once per direction. The controls preserve true placement IDs. Original merger outputs have no complete placement oracle.

## Detection

| Dataset | Correct / expected paths | Precision | Recall | Outputs detected / affected | False path alerts / negatives |
|---|---:|---:|---:|---:|---:|
| Real mergers | 120 / 120 | 100% | 100% | 105 / 105 | 0 / 594 |
| Controls | 1,622 / 1,777 | 100% | 91.28% | 175 / 195 | 0 / 50 |

There were no verifier errors. RC5 and RC6 returned byte-identical default and bare strict reports on every case. The additional RC6 policy kept the underlying findings, component mappings and verdicts identical. All 107,045 explicit assignments among 117,733 controlled input occurrences were checked and agreed with their known placements. No root or boundary mismatches were found. Unassigned or intentionally removed occurrences receive no accuracy credit.

### Real merger findings

One schema-valid hierarchical output had six duplicated IDs. SBOMGuard identified all six and we withheld that graph from path scoring. Two other outputs failed schema validation but had resolvable graphs. Including them yielded 699 scored outputs. Restricting to the 697 schema-valid, resolvable outputs preserved all 120 hits and zero false claims.

All 105 affected files were sbomasm outputs, 35 in each of flat, hierarchical and assembly modes. These represent 18 distinct input pairs. No real output demonstrated a path gain. Affected files included two patterns that the [evidence audit](../validation/phase13_audit.py) checks directly.

- **102 losses of unscoped npm expect.** The source contained both `expect` and `@jest/expect` with the same version. The scoped URL remained and the unscoped URL disappeared. For example, the setup-java and Starlette flat merge retained only the scoped URL at version 30.5.2.
- **18 lost Go relationships.** The destination URLs remained in the merged inventory but the source root no longer reached them. These came from the Mongo and node_exporter pair.

These are observed changes to declarations. The results do not establish a root cause inside the merger or a runtime effect. The generated inventories are a convenience sample. The npm inputs concentrate on GitHub Actions projects, and ecosystem and generator choices are correlated. The 700 outputs share 50 pairs, so the path counts should not be treated as independent trials.

### Controls and remaining failure modes

| Intervention | Correct / expected paths | Outputs detected / affected |
|---|---:|---:|
| Added cross-root link | 686 / 688 | 50 / 50 |
| Cut inbound links | 212 / 212 | 50 / 50 |
| Removed package and links | 212 / 212 | 50 / 50 |
| Added link and root version | 512 / 665 | 25 / 45 |

Each pair also contributed a clean disjoint union with rewritten references and shuffled components. Omitted lists remained distinct from empty lists. Five pairs had no eligible unversioned gaining root for enrichment. All 50 removals received separate missing-component evidence.

All 20 Syft inventories in this cohort had internal edges and an isolated metadata root. We left these untouched. When an output adds a version to an isolated source root, RC5 lacks a pre-existing descendant to corroborate the new anchor. This explains 151 missed relationships across 20 enriched cases. The remaining four misses were two RPMs in the Oracle Linux and rustfmt controls, each encountered twice. The component versions contain epoch prefixes while the PURLs store an epoch qualifier. The frozen coordinate logic handles this representation for Debian packages only.

| Generator pairing | Pairs | Real hits / expected | Control hits / expected |
|---|---:|---:|---:|
| CycloneDX npm + Syft | 6 | 24 / 24 | 117 / 172 |
| CycloneDX npm + Trivy | 14 | 78 / 78 | 813 / 813 |
| Syft + Trivy | 14 | — | 154 / 250 |
| Trivy + Trivy | 16 | 18 / 18 | 538 / 542 |

The dash denotes an empty positive denominator. The controls with two reachable roots yielded 1,351/1,355 hits. Those with an isolated root yielded 271/422. The difference combines generator, project and intervention effects.

## Choosing the strict policy

```powershell
.\sbomguard.exe verify examples/phase13/a.json examples/phase13/b.json examples/phase13/merged.json --strict=graph --json
.\sbomguard.exe verify examples/phase13/a.json examples/phase13/b.json examples/phase13/changed.json --strict=graph --json
```

The first example returns Review with exit 0. The second exits 1. Use bare `--strict` when every Review should fail. The new flag is mutually exclusive with bare strict. Graph policy records its reason in `decision` in JSON and prints it in terminal and HTML. Input errors still exit 2.

The graph exception only applies to an identity-only Review. It requires a unique, flat inventory keyed by consistent package declarations, one source and one candidate per mapping, no selected assignments, both source roots and dependency evidence in every document. It resolves local IDs, compares raw PURL and version declarations and requires the exact union of dependency rows including dependsOn and provides. Link ordering and local ID changes are immaterial. The exception does not assert a build identity, suppress a finding or upgrade Review to Pass.

| Cases blocked | Default | Strict | Strict graph |
|---|---:|---:|---:|
| Clean controls (50) | 0 | 50 | 30 |
| Changed controls (195) | 92 | 195 | 195 |
| Real outputs with path changes (105) | 102 | 105 | 105 |
| Real outputs without path changes (594) | 0 | 594 | 594 |
| Broken graph (1) | 1 | 1 | 1 |

We checked the 20 newly allowed cases with a separate raw declaration comparison. The remaining 30 clean blocks comprised 22 candidate-uniqueness or selection checks and eight flat-inventory or consistent-evidence checks. The policy makes no exception for new aggregate roots, ambiguous candidates or altered declarations. No real merger output qualified for relief. A path-negative label is insufficient to establish a clean merge.

A [separate replay](../validation/phase13-regression.json) on the previous 245 controls reduced clean blocks from 49 to 27 while still blocking all 195 changed controls. It is excluded from the new study metrics.

## Next research questions

Evaluate independently attested root evidence for isolated inventories, test RPM epoch handling with conflicting qualifiers and investigate a narrowly defined allowance for aggregate wrappers. Keep this cohort frozen. Any follow-up implementation needs an independent test set to measure generalization.
