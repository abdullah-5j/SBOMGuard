# Phase 23 evaluation of frozen RC9

[Study report](../docs/phase-23.md) · [Input ledger](phase23-sources.json) · [Case ledger](phase23-cases.csv) · [Results](phase23-results.json)

## Recount the study

Run `python -B validation/audit23.py` from the repository root with Python 3.11 or later. This checks the two ledger hashes, all pair allocations, per-mode findings, assignment counts and policy totals. It recounts saved measurements. Recreating original generator and merger outputs requires the archived data.

## Selection and independence

We verified the Phase 22 Windows executable and source ZIP against the recorded SHA-256 digests before fetching projects. The local protocol was recorded before acquisition. There was no independent preregistration. Searches used the GitHub repository API, filtering by primary language, 150 to 2,500 stars, recent activity, fork status and archive status. JavaScript repositories supplied the npm group.

We excluded earlier project names recorded in the input ledgers and candidate pools, compared source digests and checked prior replay document hashes. The repository name and numeric GitHub ID also had to be unique within the new sample. We retained the actual lockfiles, manifests and generated documents. URLs in the input ledger refer to moving branches. Use the file hashes to verify a later download. Fork metadata and hashes cannot detect every copied or renamed project. Common dependencies recur.

We screened 800 repositories. Of the 550 exclusions, 422 lacked a requested file, 79 had insufficient uniquely reachable coordinates, 41 fell outside size or link limits, four failed schema validation, two failed graph checks, one supplied an empty file and one generator invocation failed. No verdict was used to screen a project.

| Input | Trivy 0.70.0 | Syft 1.29.0 | CycloneDX npm 4.1.1 |
| --- | ---: | ---: | ---: |
| Go | 90 | 0 | 0 |
| Rust | 65 | 15 | 0 |
| Python | 35 | 15 | 0 |
| npm | 0 | 0 | 30 |

Only manifests and lockfiles were fetched. Generation used offline scanning or package-lock-only mode with lifecycle scripts disabled. Documents had to pass the CycloneDX 1.6 schema, have a referenced metadata component, at most 650 nodes, at least two dependency links, unique IDs and resolved endpoints. Inputs were flat and had no services or `provides` lists. All 30 Syft documents had isolated metadata roots. These were eligible only as the second member of a pair. Generator and ecosystem effects are confounded.

## Cases and labels

We combined successive groups of 100, 100 and 50 projects into 120, 120 and 60 distinct cross-ecosystem pairs. Allocation favored the least-used projects and ecosystem combinations, with deterministic hash tie-breaking. Each pair received the same 13 controlled cases as the [earlier mutation study](phase15-plan.md). The two cuts, two removals, three gains and three combined changes count as mutations. The clean union, wrapper and competing copy are separate controls. A competing copy preserves reachability and should still prevent a graph-policy pass.

For each pair we also invoked the locally pinned release of CycloneDX CLI 0.33.1, sbomasm 2.1.3 and cdx-ev 1.2.8 in flat and hierarchical modes. The cdx-ev jobs used the installed CLI entry point in persistent Python workers. These measurements describe those releases only.

We [verified reachability](phase11_labels.py) by fixed-point propagation and breadth-first traversal. Traversal stops at the opposite root. Each expected event identifies a source role, gain or loss, and canonical versioned PURL. A single cut can lose many reachable packages. Real roots require a unique matching declaration. Unresolved roots and broken references are reported outside the path denominator.

## Verification and mapping checks

We locked the cohort, document digests, expected events and evaluation code before evaluating RC9 on this sample. A batch adapter linked the unmodified core from the frozen source archive and called all four policies on each report. The first pair from each group also ran through the packaged CLI under all four policies. The cross-check compares the full report and exit status, excluding command-specific fields.

The [path scorer](phase11_score.py) validates the endpoint, pointers and every reported step against the raw documents. For controlled cases the planted occurrence IDs allow a direct comparison of every committed mapping with the intended destination. Explicitly selected pointers are [resolved through the candidate list](phase15_rescore.py). Unassigned occurrences are counted separately from incorrect choices.

For real outputs there is no planted identity map. The independent check considers a committed assignment only when the raw type, group, name, version, PURL, CPE and sorted digests identify a single source occurrence and a single output occurrence with a unique reference. This tests agreement with preserved metadata. It cannot establish that two builds contain the same bytes. A path-negative output may still have structural or identity issues. Repeated pairings and two modes per merger make observations correlated.

