# What happened when RC9 met 250 new projects?

RC9 reported **11,177 of 11,182** planted changes in package reachability. It also caught **30 out of 30** changes in actual merger outputs. The misses came from three tests involving one Python inventory. The biggest practical limitation was the volume of CI failures on real merges.

[Recount the results](../validation/phase23-replay.md) · [Inspect the case ledger](../validation/phase23-cases.csv) · [Review the losses](../validation/phase23-losses.json) · [Check the freeze](../validation/phase23-freeze.json)

## Design

We verified the archived [RC9](phase-22.md) executable and source before collecting projects. We screened 800 repositories, excluded previously recorded projects, and selected 90 Go, 80 Rust, 50 Python and 30 npm inventories generated with Trivy, Syft and CycloneDX npm. All 250 passed CycloneDX 1.6 schema checks. They contained 40,417 component and root records and 78,904 dependency links.

We paired projects across ecosystems, making 300 distinct pairs. Each pair received ten controlled changes, three controls and six actual merger runs. The two path-labeling traversals agreed on the expected changes before verification. All 5,700 outputs were scorable. A path event identifies the affected source, a gain or loss, and a versioned package URL. One edit can affect several packages.

## Controlled changes

| Intervention | Files | Expected events | Detected |
| --- | ---: | ---: | ---: |
| Cut incoming links | 600 | 1,007 | 1,007 |
| Remove a component | 600 | 1,007 | 1,007 |
| Add a cross-module dependency | 900 | 3,703 | 3,698 |
| Combine a cut with an addition | 900 | 5,465 | 5,465 |

Event precision was **100%** and recall was **99.955%**. RC9 reported all expected changes in 2,997 of 3,000 mutated files. It raised no extra path alerts, including on the 900 controls. Both graph policies blocked every mutation. Default mode blocked 1,650 mutations, because Review exits successfully by default. A CI failure and a correct path diagnosis measure different outcomes.

### Why five gains went unreported

Pairs 22, 68 and 110 used the Syft inventory of `HybridRobotics/supermimic` as the second source. Its root initially had no outgoing dependencies or version. The third gain case added both a dependency and a root version. RC9 withheld the module comparison when it could not establish root identity. These three files accounted for one, two and two missed gains.

We ran [18 separate diagnostic checks](../validation/phase23-diagnosis.json) on temporary copies after scoring. Removing only the added version left the expected graph changes intact and restored all five detections. Adding distinct synthetic digest declarations to the two `warp-lang@1.19.0` copies cleared the three clean graph blocks. It did not restore the missing gains while the root version change remained. These checks are excluded from the study scores.

## Real merger outputs

Each merger ran on all 300 pairs in flat and hierarchical modes. All 1,800 outputs passed schema validation. Independent traversal found 22 outputs with path changes across 11 pairs and five npm projects. RC9 identified every affected output, with 30 true losses and no extra path alerts.

| Merger and mode | Changed files | Graph blocks | Assembly blocks |
| --- | ---: | ---: | ---: |
| CycloneDX CLI 0.33.1 flat | 0 | 300 | 300 |
| CycloneDX CLI 0.33.1 hierarchical | 0 | 296 | 3 |
| sbomasm 2.1.3 flat | 11 | 300 | 80 |
| sbomasm 2.1.3 hierarchical | 11 | 300 | 80 |
| cdx-ev 1.2.8 flat | 0 | 300 | 300 |
| cdx-ev 1.2.8 hierarchical | 0 | 300 | 300 |

One npm input illustrates the difference between schema validity and preservation of dependencies. In pair 136, the source from `remotestorage/remotestorage.js` contained both `mdurl@2.0.0` and `@types/mdurl@2.0.0`. Both sbomasm modes retained only the scoped package. The other four outputs retained both.

Across the 30 losses, 18 involved a surviving package with a different group. In the other 12, the surviving PURL differed in its `download_url` qualifier. We counted those as changes to declared coordinates. The SBOMs do not establish whether the underlying files differed. The 30 observations span seven distinct lost PURLs. Repeated pairings and merger modes do not imply 30 independent defects.

## What strict mode actually blocked

Plain `--strict` blocked all 5,700 outputs. RC9 returned Review on 4,028 and Inconsistent on 1,672. The graph policies allowed 297 of 300 clean unions and 297 of 300 unchanged wrappers. They blocked all 300 competing-copy controls, as intended.

On the 1,778 real outputs without labeled path changes, `--strict=graph` blocked 1,774 and `--strict=assembly` blocked 1,041. Of the assembly blocks, 640 failed the declaration comparison, 297 failed the component structure or reference requirements, and 104 had competing, shared or unmatched copies. The study did not determine whether every declaration difference was acceptable. Treat these figures as CI workload. Counting all these blocks as false positives would overstate the evidence.

## False matches and limits

- The controlled cases contained 1,250,119 source occurrences. RC9 committed 1,216,392 assignments with zero wrong destinations against the planted IDs. It made no assignment to the contested copy in any of the 300 duplicate controls. The remaining 33,727 occurrences include removed and unresolved components.
- All 561,790 committed assignments on real outputs agreed with unique preserved component signatures. Real mergers supply no independent build-identity ground truth. This check cannot rule out every possible false match.
- The scorer found no wrong root references in 21,547 checks and no invalid path chains. For 57 cases, 228 CLI invocations agreed with the frozen core on the full report and policy outcomes.

This study covers the named versions and a selected set of public projects. The 30 Syft documents all had isolated roots. Shared packages, repeated projects and correlated modes limit generalization. The next priority is to separate benign declaration rewrites from meaningful changes, then retest root-version changes on a new holdout.
