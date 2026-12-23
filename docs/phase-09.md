# Phase 09 · Dependency changes in real merger outputs

**SBOMGuard RC3 identified 624 of 7,678 changes in the versioned packages reachable from a source root (8.1%).** It reported at least one matching destination in 24 of 98 affected outputs. It also identified every duplicated component ID in the study. The earlier 1,000-edit experiment deliberately retained a distinguishing digest. This evaluation used unedited merger outputs and a different scoring unit.

## Collection and scope

The [manifest](../validation/phase09-sources.json) records URLs, project revisions, input digests, image identifiers, counts and the 22 pairings. All 23 inventories passed the pinned CycloneDX 1.6 JSON schema and local reference checks. Together they contain 2,697 component occurrences including metadata roots and 7,534 source dependency links.

| Group | Inventories | Source material |
|---|---:|---|
| npm | 5 | GitHub Actions checkout, setup-node, cache and setup-python, plus the mixed cdxgen 11.10.0 build inventory |
| Python | 4 | Poetry, Cleo, Rich and Textual |
| Go | 6 | fzf, lazydocker, Task, GitHub CLI, Trivy 0.70.0 and cyclonedx-gomod 1.11.0 |
| Rust | 4 | Rustlings, ripgrep, fd and bat |
| Containers | 4 | Official Linux amd64 Alpine, Nginx, Redis and Python images |

[Trivy 0.70.0](https://github.com/aquasecurity/trivy/releases/tag/v0.70.0) produced 16 inventories from pinned project manifests and lockfiles and four directly from remote images in inventory-only CycloneDX mode. No project builds or container workloads ran. Input metadata records the image digests and platform. The Windows generator ZIP checksum was checked against the release. Three inputs are publisher-supplied inventories from [Trivy](https://github.com/aquasecurity/trivy/releases/download/v0.70.0/bom.json), [cyclonedx-gomod](https://github.com/CycloneDX/cyclonedx-gomod/releases/download/v1.11.0/cyclonedx-gomod_1.11.0_linux_amd64.bom.json) and [cdxgen](https://github.com/CycloneDX/cdxgen/releases/download/v11.10.0/sbom-build.cdx.json). The groups describe the source project. Some inventories include other package types.

Twelve within-group pairs and ten mixed pairs ran in both orders through seven modes. The [runner](../validation/phase09_run.py) reuses the [original merger commands](../validation/mergers.py). All 308 attempts completed. No mutation, mapping hint or postprocessing was applied before verification. The tested binary matches Phase 07 RC3. A second verification and audit of the same raw outputs reproduced the ledger byte for byte.

## Results

| Tool | Outputs | Pass | Review | Inconsistent | With duplicate IDs | With changed reachability¹ | At least one matching path finding |
|---|---:|---:|---:|---:|---:|---:|---:|
| [CycloneDX CLI 0.33.1](https://github.com/CycloneDX/cyclonedx-cli/releases/tag/v0.33.1) | 88 | 6 | 72 | 10 | 10 | 6 | 0 |
| [sbomasm 2.1.3](https://github.com/interlynk-io/sbomasm/releases/tag/v2.1.3) | 132 | 0 | 102 | 30 | 24 | 48 | 12 |
| [cdx-ev 1.2.8](https://github.com/Festo-se/cyclonedx-editor-validator/releases/tag/1.2.8) | 88 | 0 | 88 | 0 | 0 | 44 | 12 |
| **Total** | **308** | **6** | **262** | **40** | **34** | **98** | **24** |

¹ Only 274 outputs had unambiguous references for path comparison. The 34 others were withheld. The tools expose different numbers of modes. CycloneDX CLI hierarchical preserved the audited destination sets on all 44 runs. Review can still result from weak identity evidence.

### Reference and inventory integrity

- SG001 matched all 376 duplicate ID groups across 34 outputs, with zero extra duplicate flags. Thirty-two of those outputs passed the JSON schema check. We found no dangling references.
- All 102 absent versioned PURL observations were reported by SG003. These represent 34 Go package URLs in three sbomasm outputs with Trivy first. Reversing the input order preserved those URLs. A matching package name and version can still conceal a change in qualifiers such as package versus module.
- Six more SG003 reports concerned the absent unqualified `public.key` asset in the mixed cdxgen pair. The raw type, group, name and version were checked separately.
- Six outputs failed schema validation, all sbomasm modes and both orders for cdxgen plus setup-node. The remaining 302 passed. An invalid schema does not preclude parsing a declared graph.

### Direct relationships

The independent audit compared 92,672 source PURL-to-PURL edge observations across 274 outputs with unique references. It found 28 lost links and no additional links under its root-link exemption. SBOMGuard named none of the losses as SG004 or SG005. The 28 losses were seven repeated links in four schema-invalid sbomasm flat or assembly outputs for the mixed cdxgen pair. One example is `pkg:gem/cdxgen@latest` to `pkg:gem/ostruct@0.6.3`. Those four outputs were Inconsistent for a separate missing asset. The other two invalid outputs had duplicate IDs. **No direct versioned PURL edge loss was established in the 270 schema-valid, uniquely referenced outputs.**

### Root reachability

A source can gain a route to a package when shared intermediate components acquire the union of both input dependency lists. Even if every direct package relationship survives at the aggregate level, attributing dependencies to an individual module can become unreliable.

| Pair group | Outputs | Scorable graphs | Changed graphs | Changed destinations | Identified |
|---|---:|---:|---:|---:|---:|
| npm including cdxgen | 42 | 30 | 20 | 1,048 | 0 |
| Python | 28 | 24 | 18 | 798 | 0 |
| Go | 42 | 34 | 24 | 2,448 | 192 |
| Rust | 28 | 24 | 20 | 2,784 | 0 |
| Containers | 28 | 22 | 16 | 600 | 432 |
| Mixed pairs | 140 | 140 | 0 | 0 | 0 |
| **Total** | **308** | **274** | **98** | **7,678** | **624** |

Of 7,646 gains and 32 losses, all 624 matches were gains. The 32 losses occurred only in the four schema-invalid graphs above. Restricting scoring to schema-valid graphs leaves 94 changed outputs and 624 of 7,646 changes identified. The same source, direction and destination can recur across input orders and tools. Collapsing these repeated observations yields 951 distinct source, direction and destination combinations, 78 of which were identified at least once.

**Two concrete examples**

1. In `container-alpine_container-nginx_ev-flat.json`, the Alpine root gained a path through the shared operating-system entry to `nginx-module-image-filter`. The two references are at `/dependencies/70/dependsOn/0` and `/dependencies/0/dependsOn/9`. SBOMGuard named all 53 new destinations via SG008. This concerns the reported dependency graph. No software was installed in the Alpine image.
2. In `npm-checkout_npm-setup-node_asm-flat.json`, both roots pointed at one `package-lock.json` component. Checkout could now reach `@actions/cache@4.0.3`. The output references are at `/dependencies/59/dependsOn/0` and `/dependencies/0/dependsOn/0`. The verifier raised three SG007 warnings and skipped both module checks. It named none of the 81 new destinations across the two roots.

Sixteen changed outputs had every destination identified, eight had partial identification and 74 had none. Among the 98 affected outputs, 92 were Review and six were Inconsistent. None received Pass. Default policy returns success on Review. Strict mode would block all 98, along with 170 other reviews where this audit found no changed destination.

## How the independent audit works

The [audit code](../validation/phase09_audit.py) walks metadata, nested components and raw dependency declarations. It compares duplicate and dangling IDs before traversal. It normalizes version-bearing package URLs using Python packageurl, independently of the Rust engine. Missing versions and file nodes do not contribute scored destinations, but the traversal can pass through them.

A module root must match one output occurrence by declared type, group, name, version and versioned PURL. This permits a uniquely named Trivy source directory to serve as a graph anchor even when it lacks a version. Both roots must be located, and traversal stops at the other source root. The auditor compares destination sets by breadth-first search, then independently propagates root membership through raw edge lists to check the same sets. It verifies the actual references in returned SG008 and SG009 paths. Exact credit requires the same source role, direction and normalized destination. There were zero unmatched reported path changes in this scope.

The [results ledger](../validation/phase09-results.json) retains output hashes, verdicts, per-run counts, sample traces and the full scored destination list. Each `audit.paths` row holds source role, expected diagnostic, a zero-based index into `path_purls` and a Boolean match. Direct edges are compared as sets across both inputs, exempting added links between source roots.

## Limits and next experiment

This convenience sample shares generators, package families and input files. The four npm lockfile projects are all GitHub Actions. The same pair can produce repeated observations of the same issue. A deliberate deduplication policy can alter root reachability while meeting the merger's intended semantics. These counts measure preservation of declared graphs, without asserting product defects, runtime changes, or general detection rates.

A useful follow-up is a separate root-level path check when both roots have unique preserved provenance, even if an intermediate file lacks version evidence. Keep this distinct from assigning a build identity. Test it against roots with identical names, duplicate IDs, reordered input and deliberate aggregation before changing default policy.

See [replay instructions](../validation/phase09-replay.md).
