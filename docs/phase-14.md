# Phase 14 · Recovering missed paths without changing component assignments

RC7 recovered 155 path changes missed by RC6 on the Phase 13 controls. Both builds found all 120 losses on comparable real merger outputs. The most useful real-world finding was a reproducible [npm scope collision in sbomasm](sbomasm-namespace.md).

## Paired results

The replay used 100 frozen source SBOMs from three generators, 50 pairs, seven merger configurations and two input orders. Each case received one RC6 graph run and four RC7 policy runs. All 4,725 invocations used the same source and output bytes per case. Label hashes and candidate binaries were checked. [Run instructions](../validation/phase14-replay.md) · [Results by generator, ecosystem, mode and root status](../validation/phase14-results.json) · [Case ledger](../validation/phase14-cases.json)

| Measure | RC6 | RC7 |
|---|---:|---:|
| Real root-to-PURL losses detected | 120 / 120 | 120 / 120 |
| Real outputs with a change detected | 105 / 105 | 105 / 105 |
| Real negative outputs with false path claims | 0 / 594 | 0 / 594 |
| Controlled changes detected | 1,622 / 1,777 | 1,777 / 1,777 |
| Controlled recall | 91.28% | 100% |
| Changed controls detected | 175 / 195 | 195 / 195 |
| Clean controls with false path claims | 0 / 50 | 0 / 50 |
| Wrong assignments with known placements | 0 / 107,045 | 0 / 107,045 |

The 700 real outputs include one with six duplicate reference IDs. RC7 flagged all six and withheld the path score. The other 699 outputs contributed 120 losses and no gains. The 245 controls contained 1,353 gains and 424 losses. Observed path precision was 100% in both groups. All prior true events survived when compared by source, direction and versioned PURL. All 945 mapping arrays matched exactly. Of 117,733 known control occurrences, 10,688 remained unassigned. Checks of 1,987 reported root anchors found no wrong roots.

## Where the 155 gains came from

**151 paths across 20 controls.** A Syft file root had no incident edges, then gained a version and a link to the other module. RC7 requires a unique candidate with only a version added, an unchanged peer root, exclusive versioned PURLs and an internal non-self dependency. All original node counts and links must survive. New edges must leave the candidate and target packages reachable from the peer. The inferred evidence records the size of the retained inventory in `modules[].provenance.isolated_inventory`. It does not select a build.

**Four paths across two controls.** Oracle Linux's `oraclelinux-release` and `redhat-release` carried numeric epochs in the declared version and in a separate PURL qualifier. RC7 checks the numeric prefix against the qualifier and the entire remaining version and release against the PURL. This follows the [RPM version structure](https://rpm.org/docs/latest/man/rpm-version.7). The same two packages appeared in both the gain and enriched-root controls. Missing or conflicting evidence never triggers the split-epoch exception.

## Choosing a CI policy

| Blocked cases | RC6 graph | RC7 graph | RC7 assembly | Bare strict |
|---|---:|---:|---:|---:|
| Clean controls | 30 / 50 | 22 / 50 | 22 / 50 | 50 / 50 |
| Changed controls | 195 / 195 | 195 / 195 | 195 / 195 | 195 / 195 |
| Real path changes | 105 / 105 | 105 / 105 | 105 / 105 | 105 / 105 |
| Real outputs without a labeled path change | 594 / 594 | 594 / 594 | 370 / 594 | 594 / 594 |
| Broken real output | 1 / 1 | 1 / 1 | 1 / 1 | 1 / 1 |

A policy block may reflect identity uncertainty or an omitted declaration. Path precision counts only supported SG008 and SG009 claims. Default and bare strict exit codes stayed unchanged. Default blocked 102 of 105 changed real outputs and 92 of 195 changed controls. Use a strict policy when a Review should stop the build.

- `--strict` blocks every Review.
- `--strict=graph` accepts only eligible identity-only reviews after verifying unique component and declaration equality. It recognizes a distinct application wrapper that links or contains exactly both roots. A package nested under the wrong source fails. Omitted and explicitly empty lists stay distinct.
- `--strict=assembly` additionally accepts omitted empty leaf dependency lists under a verified wrapper. It still checks every nonempty dependency, provides declaration and supported identity field. Only use it where losing an explicit empty list is acceptable. The verdict remains Review.

Independent reconstruction checked all 252 assembly exceptions. The 224 additional real exceptions involved 27,040 omitted empty declarations across the repeated outputs. A separate challenge removed one non-wrapper link from every allowed case. All 252 altered copies blocked. Those checks and the 42 namespace probes are outside the 945-case denominator. The remaining 22 clean-control blocks involve repeated, competing or selected candidates.

## Limits

This is a regression study on known cases used to design RC7. The new path detections all came from controls. Repeated orders and configurations are correlated. The controls supply known placements. Unchanged real mappings show no new assignments but cannot validate every real build identity. Zero observed false matches does not establish a zero error rate on future SBOMs. A fresh holdout should include independently generated isolated roots, conflicting RPM epochs and more real gains before broadening the default policy.
