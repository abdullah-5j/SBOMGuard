# Phase 11 · Generalization on unseen SBOMs

**RC4 identified 31,624 of 31,760 changed root-to-package relationships. We observed zero false path alerts in 440 comparable negative outputs.** The aggregate hides two important limits. All 136 missed relationships came from a single container pair, and adding a version to a previously unversioned root suppressed every path finding in 45 matched controls.

[Protocol](../validation/phase11-plan.md) · [Frozen RC4](../validation/phase11-freeze.json) · [Inputs and exclusions](../validation/phase11-sources.json) · [Labels](../validation/phase11-labels.json) · [Results](../validation/phase11-results.json) · [Case ledger](../validation/phase11-cases.json) · [Replay](../validation/phase11-replay.md)

## What the experiment measures

For each source root, compare which normalized, versioned package URLs are reachable before and after a merge. Stop at the other module's root. Count a destination once per output, source role and direction regardless of the number of paths. SG008 is a gain and SG009 is a loss. A correct finding must name the right destination and supply a valid chain of dependency declarations. The check concerns the declared graph. It cannot establish runtime behavior, intent, or whether a merger's chosen semantics are appropriate.

| Unit | True positives | False positives | False negatives | True negatives | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|
| Changed relationships | 31,624 | 0 | 136 | Undefined | 100% | 99.57% |
| Outputs with any path change | 192 | 0 | 4 | 440 | 100% | 97.96% |

Output false-positive rate was 0/440. We did not define a universe of negative destination claims. Output-level detection credits any path alert on a changed output. The relationship score requires exact agreement. All 31,624 positive findings had valid witnesses, including 31,616 with evidence from the other source. There were no unsupported endpoints. A zero observed count cannot guarantee zero future errors.

## Sample and methods

The input set contains ten npm, ten Python, ten Go and ten Rust repositories plus ten official Linux amd64 container images. We accepted the first ten eligible inputs per group and logged 44 exclusions. The selection rules capped size at 650 occurrences and required a schema-valid flat inventory with unique, resolved references and a reachable unique versioned package. Trivy 0.70.0 generated the inventories. They contain 6,036 component occurrences including roots and 10,343 declared links.

We checked earlier Phase 05, 08 and 09 manifests for overlapping repository or image families, documents and available artifact hashes. The holdout is new at project level. Transitive packages, base layers, generator and merger versions can recur. The 50 inputs appear twice each across 25 same-ecosystem and 25 mixed pairs. Seven modes ran in both orders on each pair. Repeated outputs share both inputs and tool behavior. Treat the rates as descriptive measurements of this sample. The convenience sample and correlated observations do not justify an independent-trial population interval.

The internal protocol and RC4 release were frozen before collection. The Rust files, executable and archives were SHA-256 checked. The independent Python reader identified unique preserved roots by type, group, name, version and versioned PURL. Breadth-first traversal and fixed-point propagation agreed on destination sets. Both used the same PURL normalization and root choices, so this is a consistency check with shared assumptions. We saved and hashed the labels before invoking RC4. We verified document roles, link continuity, boundaries, endpoint IDs, reference and definition pointers against the raw files. A second count from destination fields agreed. Replaying both policies reproduced all 945 default reports and strict exit statuses.

## Real mergers

All 700 invocations produced schema-valid CycloneDX 1.6 JSON. No verifier invocation failed. The schema-valid sensitivity analysis is therefore identical to the primary result. Duplicate IDs prevented unique graph interpretation in 64 outputs. RC4 detected 1,010/1,010 duplicated ID groups with no extra flags. No dangling references occurred, so dangling-reference recall is undefined. Withholding the 64 ambiguous cases gives **636/700 path coverage (90.86%)**.

| Merger mode | Scored / 100 | Detected / affected outputs | Correct / changed relationships |
|---|---:|---:|---:|
| CycloneDX CLI 0.33.1 flat | 84 | 8 / 8 | 240 / 240 |
| CycloneDX CLI hierarchical | 100 | — | — |
| sbomasm 2.1.3 flat | 100 | 46 / 48 | 7,846 / 7,914 |
| sbomasm hierarchical | 52 | — | — |
| sbomasm assembly | 100 | 46 / 48 | 7,846 / 7,914 |
| cdx-ev 1.2.8 flat | 100 | 46 / 46 | 7,846 / 7,846 |
| cdx-ev hierarchical | 100 | 46 / 46 | 7,846 / 7,846 |

A dash indicates no positive examples. Across all modes and orders, 24 of 50 pairs exhibited a change and 23 of those 24 had a path alert. All 196 affected outputs came from same-ecosystem pairs. **All 350 mixed outputs were path negatives.** They support a false-alarm check only. The controls below supply mixed positive cases.

| Source root | Correct / changed relationships | Recall |
|---|---:|---:|
| npm | 5,856 / 5,856 | 100% |
| Python | 1,808 / 1,808 | 100% |
| Go | 10,592 / 10,592 | 100% |
| Rust | 12,944 / 12,944 | 100% |
| Container | 424 / 560 | 75.71% |

### Four files explain the gap

The HTTPD 2.4.63 Alpine and Memcached 1.6.38 Alpine pair produced 20 gains and 14 losses per affected output in sbomasm flat and assembly, in both orders. RC4 skipped the path comparison for both roots because their dependency neighborhoods changed or could not be resolved. It marked all four files Inconsistent through missing components and direct-link differences. Across the entire corpus, RC4 reported **31,624/31,704 gains and 0/56 losses**. Every lost destination also disappeared from the output inventory. SG003 separately flagged all 56 disappearances.

The ten additional SG003 package-coordinate observations involved `pkg:npm/mkdirp@3.0.1`. Each output retained that URL with a conflicting SHA-1 value. A missing compatible build and a missing URL are different claims. We verified the conflict in each output. The path precision figure excludes component and direct-link claims.

### CI behavior

| Real output group | Count | Default exit 1 | Strict exit 1 |
|---|---:|---:|---:|
| Changed path set | 196 | 8 | 196 |
| Unchanged path set | 440 | 6 | 432 |
| Broken references | 64 | 64 | 64 |
| Total | 700 | 78 | 692 |

RC4 returned 614 Review, 78 Inconsistent and 8 Pass. Strict policy also blocks Review. The six default blocks with unchanged reachable destinations involved the hash conflict and direct-link changes. A path negative can have other meaningful differences. For a CI gate focused on reachability, inspect findings and coverage directly. Treating Review as confirmed damage would produce substantial noise.

## Controlled changes on the same projects

Each clean union preserved every occurrence with new local IDs and deterministic component ordering. We tracked placements by construction. Loss cuts incoming links to one reachable package, removal also deletes the component, and gain adds a link to a peer's package. All downstream changes count. The enrichment arm repeats a gain and adds version 1.0.0 only to the gaining output root. Five container pairs already had versioned roots through OCI PURLs.

| Intervention | Cases with a path alert | Same-ecosystem hits / expected | Mixed hits / expected | Overall path recall |
|---|---:|---:|---:|---:|
| Clean | 0 / 50 | — | — | — |
| Added link | 49 / 50 | 137 / 147 | 186 / 193 | 95.00% |
| Lost incoming links | 49 / 50 | 35 / 54 | 53 / 54 | 81.48% |
| Removed package | 16 / 50 | 11 / 54 | 28 / 54 | 36.11% |
| Added link and root version | 0 / 45 | 0 / 75 | 0 / 193 | 0% |

All 50 removals received SG003, including those without path findings. On the 45 matched gain cases the original result was 261/268 relationships and 45/45 outputs. With root version enrichment the result fell to 0/268 and 0/45. All 45 returned Review.

There were zero incorrect path claims in the controls. RC4 made 53,352 explicit occurrence assignments over 59,299 input occurrences, including 50 intentionally removed occurrences. No explicit placement contradicted the generator. Unassigned occurrences receive no credit. Among the 50 clean controls, 49 returned Review for unresolved identity (SG007), one passed and zero blocked by default. Strict mode blocked 49. The clean result rules out neither other types of errors nor future false matches.

## Interpretation and next experiment

The [Phase 10 replay](phase-10.md) covered 7,678/7,678 known relationships across 274 comparable outputs. This holdout shows strong detection of gains on new projects with the same toolchain and weak evidence for complete losses, changed root metadata and containers. The two studies differ in composition. The difference in recall is not an implementation regression.

Prioritize explicit coverage reasons and safe treatment of root version enrichment, then report lost destinations alongside missing-component findings without double-counting. Preserve ambiguity when root evidence conflicts. Any fix should use these examples as development cases and reserve different projects and a second generator for the next prospective test.
