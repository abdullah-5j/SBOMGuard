# Phase 08 protocol before scoring

The test subject is the unchanged Phase 07 Windows x64 executable, SHA-256
`3cd67715664935b9613249c4ff5f7cff99812926f530945a8f894104aaf85221`.
The 100-file source list in this directory has SHA-256
`3cbadc1a24f90d446882ffcb68d6432f369d3359bc5a04c7ae5cb20030ca7eb3` (LF).
No mapping file or outcome-dependent replacements. Count input errors and abstentions in the denominator.

## Corpus

Use published Maven Central CycloneDX 1.6 JSON inventory files outside the previous project families. One artifact per normalized VCS identifier from GitHub or Apache GitBox. Screen for schema validity, a metadata root, a flat inventory, unique local IDs, at most 350 nodes, at least four distinct resolvable dependency edges and a reachable dependency target with a PURL, SHA-256 and additional hash evidence. No services or provides links. This is a convenience sample from the Maven index. VCS labels can be inherited from a parent POM.

## Baseline and interventions

For each source A create a one-component B from one dependency target, retaining its PURL and version but using a deliberately different SHA-256. Keep both builds in the output. Give every output node a fresh opaque local ID and deterministically reorder components. Keep only SHA-256 on the original target in the output. This models a merge that drops supplemental hashes. Track all placements by construction before invoking the verifier. Use SHA-256 ranking with a fixed seed and source file hash for reproducible choices.

Run one clean control and ten independent mutations per SBOM. On three distinct edges each, delete the edge, redirect it to a different existing non-neighbor or replace its target with an undefined ID. On a fourth edge redirect to the alternate build. Restore the control before every edit. Ordinary redirects prefer real components and may use the companion if all real destinations are occupied. Keep the metadata root in its original role.

## Scoring

Credit only an Inconsistent verdict with the correct diagnostic and exact supporting evidence. Require the old source and target references and definition pointers for SG004, both old and new for SG005 and the exact missing ID and pointer for SG002. Track other hard findings separately. Compare all automatic selections including exact matches to the known placement. Shared or ambiguous statuses do not count as selections. Count any incorrect selection, including on controls. Report clean rejections, reviews, incomplete checks and unique source placements separately from repeated observations.

Outside the 1,000 mutations, remove the competing target's hash evidence from A and repeat the preserved and redirected cases. The expected decision is to abstain on the source target in both. Report these ambiguity probes separately. A correct guess without sufficient evidence still fails this abstention test. The original Phase 06 binary may be replayed on the same generated files as a baseline. No model changes during this evaluation.
