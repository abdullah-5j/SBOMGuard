# Phase 12 · Root identity and dependency loss

**RC5 recovered 510 previously missed root-to-package changes in 106 cases.** It preserved all earlier hits. Neither candidate emitted an incorrect path finding on a scored case. Component mappings, direct build comparisons, coverage, verdicts and policy exits stayed identical across all 945 cases.

This is a **paired regression study**. We used the Phase 11 misses to design RC5. The results measure how well the fixes address those cases. Reserve new projects and a different generator for the next evaluation of generalization.

[Original protocol](../validation/phase11-plan.md) · [RC4 results](phase-11.md) · [RC5 freeze](../validation/phase12-freeze.json) · [Counts](../validation/phase12-results.json) · [945 cases](../validation/phase12-cases.json) · [Replay guide](../validation/phase12-replay.md)

## Results

Each hit requires the correct output, source role, direction and normalized versioned package URL, plus a verifiable path. Multiple paths to the same destination count once. A missing component finding alone earns no path credit.

| Stratum | RC4 hits | RC5 hits | Expected | Additional hits |
|---|---:|---:|---:|---:|
| Real mergers, gained paths | 31,624 | 31,704 | 31,704 | 80 |
| Real mergers, lost paths | 0 | 56 | 56 | 56 |
| Controlled gain | 323 | 340 | 340 | 17 |
| Controlled loss of inbound links | 88 | 108 | 108 | 20 |
| Controlled package removal | 39 | 108 | 108 | 69 |
| Controlled gain with version enrichment | 0 | 268 | 268 | 268 |

**Real mergers.** Path recall rose from 99.57% to 100% with observed precision of 100% in both candidates. Detection at the output level rose from 192/196 (97.96%) to 196/196 (100%). Both had zero path alerts in 440 negative outputs. All 136 recovered relationships came from HTTPD and Memcached in sbomasm flat and assembly modes, both input orders. The 64 outputs with broken references stayed outside path scoring. Both versions flagged all 1,010 duplicate ID groups. All 350 mixed-ecosystem real outputs were negatives. Repetition across modes and orders means the events are correlated.

**Controlled experiments.** Recall rose from 450/824 (54.61%) to 824/824 (100%). The number of affected controls with a path alert rose from 114/195 to 195/195. Neither version raised a path alert in the 50 clean controls. All 50 removals continued to receive a separate SG003 missing-component finding. The controls include mixed-ecosystem positive cases.

**False matches.** We checked the full mapping arrays for all outputs. The controlled generator provided ground truth for explicit placements. All 53,352 assignments agreed with the known locations across 59,299 input occurrences. Unassigned occurrences, including 50 intentionally removed ones, earned no placement credit. We separately checked 1,853 reported root locations and 1,628 module boundary pointers against the original labels. These are evidence checks and can revisit a root. Real merger outputs lack complete build placement truth.

**CI policy.** RC5 supplies more evidence within existing Review or Inconsistent verdicts. Strict policy still blocks 49 of 50 clean controls due to unresolved identity, and 432 of 440 path-negative real outputs. Default policy blocks zero clean controls and six path-negative real outputs. A negative path label does not rule out a different discrepancy. These figures limit how much a CI workflow can infer from an exit code alone.

## Implementation

1. **Root inference.** Prefer a unique unchanged declaration. If only the version was added in the output, require a unique compatible root on both sides and the same unique versioned descendant in both bounded traversals. That descendant must retain its full key and be absent from the peer inventory. Reject competing candidates before looking at descendants. The optional JSON field `modules[].provenance.version_support` records the supporting PURL. The root remains unassigned at build level.
2. **Changed neighborhoods.** Allow a bounded coordinate comparison when a changed direct link prevented the full module comparison, including graphs without ambiguous mappings. Stop at the peer root. Skip broken graphs and modules that already received a full comparison. This preserves alternate routes and avoids duplicating findings.
3. **Absent destinations.** SG009 can now include the original path to a URL that disappeared entirely. All matching source packages must independently lack a compatible output occurrence. A same-kind, same-name output with incomplete or contradictory coordinate evidence suppresses that inference. Direct coordinate changes remain restricted to coordinates declared on both sides.
4. **Debian versions.** Some collected PURLs use an explicit epoch qualifier while the component declares the epoch as a prefix. For coordinate evidence, RC5 verifies both the numeric epoch and the remaining version and retains the qualified URL. Build matching keeps its original requirements. See the [Debian version field](https://www.debian.org/doc/debian-policy/ch-controlfields.html#version).

## Additional checks

We ran both frozen executables under default and strict policies on the same 945 documents, for 3,780 verification calls. Every RC4 result matched its archived report after checking file roles and allowing parent-directory relocation. The RC5 path scorer used the unmodified Phase 11 labels and scoring module. The audit also compared hit sets and checked root pointers, boundary pointers and enrichment support.

Outside the main totals, [135 additional checks](../validation/phase12-guards.json) reused the 45 eligible enrichment pairs. Version-only edits produced no path alert in 45/45 cases. Competing output roots and same-name roots lacking a retained source-specific descendant each caused the candidate to withhold the inferred comparison in 45/45 cases. The latter groups test abstention under ambiguity. They are excluded from the clean negative denominator.

The Rust tests cover conflicting metadata, alternate paths, root collisions, Debian epochs and removal witnesses. Earlier direct-link fixtures now assert the extra reachability findings alongside their original expectations. The release is an unsigned evaluation build. No inference establishes runtime impact, package authenticity or merger intent.
