# Phase 06 | Partial graph reconciliation

SBOMGuard 0.1.0-rc.2 checks resolvable relationships even when other IDs or package identities remain uncertain. The first candidate stopped the whole comparison. The new report keeps partial coverage separate from the severity of any findings.

## Paired replay

Both Windows x64 executables read the same original, companion and merged files for each trial. The runner reused the Phase 05 generator, corpus digests and first-target selection. No upstream downloads or new merger runs were needed. The [case ledger](../validation/phase06-comparison.json) records executable hashes, the SHA-256 of each generated merge, finding codes and candidate coverage.

| Deliberate change | Trials | Phase 05 exact | Phase 06 exact |
|---|---:|---:|---:|
| Deleted link, SG004 | 12 | 7 | 10 |
| Redirected link, SG005 | 12 | 7 | 10 |
| Dangling target, SG002 | 12 | 12 | 12 |
| Total | 36 | 26 (72.2%) | 32 (88.9%) |

**Six more exact detections, up 16.7 percentage points.** All 26 earlier detections survived. Each exact match requires Inconsistent, the right code and the planted reference. For a deletion, the source endpoints and their JSON pointers must match. For a redirect, the merged endpoint and location must match too. For a dangling target the missing ID and target pointer must agree.

All six gains came from three related cdxgen releases. Each has ambiguous packages elsewhere in the graph. In the 12.0.0 redirect case SBOMGuard checked 972 of 974 source and output target occurrences. The two excluded occurrences involved a competing ostruct candidate. The modified edge to the Babel parser remained independently checkable.

Four changes lacked exact evidence. In npm-integrity the source of the edited dependency has no version. In npm-local its original target has no version. Both losses and the npm-integrity redirect remained Review. The npm-local redirect yielded SG006 for the added link and SG007 for the unresolved identity. That triggered a hard finding without establishing which original link was replaced. Overall, 33 of 36 modified cases exited 1 by default. Three exited 0 with Review.

Both versions returned **9 Pass, 5 Review and 0 Inconsistent** for the 14 clean controls. Strict mode would reject all five clean reviews as well as all 36 modified cases. These counts characterize this small, deliberately selected corpus. They do not predict an accuracy rate on independent deployments. The 42 historical merger outputs were rescored separately. Their verdicts were unchanged, although individual findings and module coverage can differ. See the [old](../validation/results.json) and [new](../validation/phase06-study.json) study records.

## What the engine checks

1. Validate source inventories as trustworthy baselines. Source reference failures still return input error 2. Keep successfully resolved output declarations alongside broken references.
2. Exclude ambiguous source keys, their competing output keys and duplicate definitions on both sides. Retain skipped declaration IDs, pointers, relationship types and reasons. Keep identical partial candidates unresolved even when local IDs happen to agree.
3. For a broken merged target, avoid claiming a loss on the corresponding sender and relationship type. For a broken sender, use the target as the boundary. When neither endpoint is unique, suppress unprovable losses for that relationship type. Independently confirmed preserved declarations survive.
4. Compare the remaining relationships. Infer a redirect only with one lost and one added target in a fully resolved dependency neighborhood. Otherwise report supported direct changes separately. A provides issue has its own relationship type.
5. Evaluate module reachability only for roots whose original and merged traversals avoid unsafe areas. A different module can still be checked. This is a conservative per-module decision. SBOMGuard makes no claim about the absence of a path through a skipped region.

See [scope.rs](../crates/sbomguard-core/src/scope.rs), [reconcile.rs](../crates/sbomguard-core/src/reconcile.rs) and the [regression tests](../crates/sbomguard-core/tests/phase06.rs).

## Try the partial example

```powershell
. ./scripts/Use-Rust.ps1
$files = @("examples/phase06/a.json", "examples/phase06/b.json", "examples/phase06/merged.json")
cargo run --locked -q -p sbomguard-cli -- verify @files
cargo run --locked -q -p sbomguard-cli -- verify @files --json
```

Expect exit 1 and Inconsistent. Two builds could satisfy the runtime identity, which produces SG007. The independent feature dependency switched from codec to cache, which produces SG005. Six of eight raw link occurrences were checked. The other two are visible under `skipped_links`. The worker module remains checkable.

## Report version 2

- `coverage.status` is `complete`, `partial` or `withheld`. `verdict` remains Pass, Review or Inconsistent. The compact Rust report exposes `coverage_status`. Use `reconcile` to retrieve all counts and evidence.
- `coverage.checked` and `coverage.total` count individual target occurrences across both sources and the merged output, including dependsOn and provides, before deduplication. A preserved link declared once on each side contributes two occurrences. A checked discrepancy counts toward coverage. Coverage is independent of correctness.
- `coverage.sources` and `coverage.merged` give separate checked and skipped counts. `percent` is floored to two decimal places and null when there are no declared targets.
- `edges_checked` remains true only for complete direct reconciliation. Partial reports can include checked `relationships` alongside `skipped_links`. A disconnected identity issue can produce 100% link coverage with Partial and Review. Always inspect the verdict and status.
- `modules[].skipped_reason` records module-level coverage. For full coverage require complete direct checks and no skipped modules. Default and strict exit rules remain unchanged.

## Replay the comparison

Use the [Phase 05 cache instructions](../validation/README.md) to download the pinned corpus if needed. Give the comparison script both executable paths. It requires Python 3.11+ and the standard library. The independent schema replay also uses the dependency in validation/requirements.txt.

```powershell
python -B validation/compare.py $phase05Exe $phase06Exe validation/cache local-comparison.json --check
python validation/render.py local-comparison.html
```

The first command compares trial records against the pinned results. The renderer displays the bundled paired ledger. The [benchmark timings](../benchmarks/README.md) were measured on Phase 05 and have not been attributed to this candidate.
