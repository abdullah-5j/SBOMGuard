# Can a frozen verifier detect changes in unfamiliar projects?

[Paper](../paper/SBOMGuard-1.0.0.pdf) · [Plan](../validation/phase25-plan.md) · [Inputs](../validation/phase25-sources.json) · [Cases](../validation/phase25-cases.csv) · [Offline audit](../validation/phase25-replay.md)

The [RC10 replay](phase-24.md) recovered five changes missed by RC9. Those cases helped shape the fix. For this evaluation we froze RC10 before selecting a fresh sample, then sealed the labels before scoring. The author ran the evaluation. It tests generalization to new repositories within the recorded history. There was no outside replication.

## What changed?

Of 338 repositories screened, 100 qualified. The sample contains 35 Go, 30 Rust, 20 Python and 15 npm projects. We formed 120 cross-ecosystem pairs. Each appears in 19 cases. The unit counted below is a source application gaining or losing access to a distinct versioned package URL within one case. Multiple routes to the same package count once.

| Cases | Outputs | Outputs with changes | Labeled changes | Missed | Extra |
| --- | ---: | ---: | ---: | ---: | ---: |
| Controlled mutations | 1,200 | 1,200 | 7,254 | 0 | 0 |
| Path-preserving controls | 360 | 0 | 0 | 0 | 0 |
| Merger outputs | 720 | 20 | 26 | 0 | 0 |

All 2,280 outputs were scorable. The controlled changes comprise 4,188 gains and 3,066 losses. Both event precision and recall were 100% in each positive set. No invalid evidence chain was recorded. No duplicate or dangling references occurred, so this study gives no positive evidence for those detectors.

All 26 merger losses occurred in sbomasm 2.1.3, with the same ten pairs affected in each mode. They involve `retry` (12), `http-cache-semantics` (6), `expect` (4) and `send` (4). In pair 69 the flat output omits `pkg:npm/retry@0.12.0`, which the opendive root previously reached. Repeating an observation across modes or pairs does not establish another independent defect. These results apply to the pinned tools.

A post-study [recursive SQL traversal](../validation/verify25.py) recomputed all events directly from the archived files. It agreed with the locked labels and raw reports case by case. It reused the labeled roots and package URL parser.

## What could we match?

The checker committed to 477,893 of 491,127 controlled source occurrences. None contradicted the planted references. The remaining 13,234 include deliberately removed components and unresolved identities. No disputed duplicate was selected. All 8,725 reported root or boundary checks agreed with the labels.

Real mergers supply no planted identities. For 220,692 selections, the exact raw type, group, name, version, package URL, CPE and sorted declared hashes uniquely located an output occurrence. All selections agreed with that check. This shares evidence with the verifier and cannot establish binary equivalence.

## Which CI policy should I use?

Start in reporting mode and inspect the findings. A default zero exit can include a Review. Default blocked only 669 of 1,200 mutations. Plain strict blocked every case. Graph and assembly each stopped all mutations and all 120 challenged duplicates, while allowing every clean union and wrapper.

On merger outputs, default blocked 20, graph blocked 718, and assembly blocked 322. All three stopped every output with a labeled change. Among the other 700, assembly stopped 302. Those cases lacked a sufficient declaration or identity proof. A path label alone cannot decide whether those blocks were appropriate. Check your own generator and merge mode before enforcing either policy.

## What goes into 1.0.0?

Only the Cargo version changed in the verifier. The versioned build produced byte-identical batch reports and four policy decisions on every case. A sample of 228 frozen CLI invocations also agreed with the batch adapter. See the [machine-readable totals](../validation/phase25-results.json) for the mode and ecosystem breakdown.
