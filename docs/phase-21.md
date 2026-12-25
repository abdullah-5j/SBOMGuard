# When repeated dependency rows hide a merge problem

A merged SBOM can preserve every distinct link and still repeat a dependency row. During the [cdx-ev investigation](https://github.com/Festo-se/cyclonedx-editor-validator/issues/988), six rows occurred eight times each in a merge of node_exporter with a MongoDB inventory. The earlier verifier reported identity uncertainty without identifying the 42 extra rows.

## Reproduce the three checks

From the repository root, run the following commands. Both exit 1 for the example.

```sh
cargo run --locked -q -p sbomguard-cli -- inspect examples/phase21/merged.json --json
cargo run --locked -q -p sbomguard-cli -- verify examples/phase21/a.json examples/phase21/b.json examples/phase21/merged.json
```

Open [the merged document](../examples/phase21/merged.json). Its four rows preserve both original links. Each diagnostic includes the JSON pointers needed to investigate it.

| Code | What the example shows | Verification |
| --- | --- | --- |
| SG010 | Rows 0 and 1 both declare `a → x`. Each exact group includes the original and all copies. | Error |
| SG011 | Row 2 explicitly declares no children for `a`, while rows 0 and 1 list `x`. | Review |
| SG012 | Row 3 lists `y` at both `/dependencies/3/dependsOn/0` and `/dependencies/3/dependsOn/1`. | Error |

Checks use local reference strings within a single document. SG010 compares the supported CycloneDX 1.6 fields, including list order and field presence. SG011 compares sets of targets within each explicitly supplied field. Reordering a list, omitting a field or declaring complementary relations cannot by itself trigger SG011. SG012 works within each individual array. A target shared by two parents is legitimate. Both `provides` and `dependsOn` are checked separately.

SG011 records disagreement between declarations. Some tools deliberately combine partial lists. The verifier compares the union of declared links and retains the original pointers. It does not pick a winning row. A standalone SG011 permits the default exit 0 and blocks strict policies. SG010 and SG012 make the verdict Inconsistent. Inspection exits 1 if it finds any problem. Verification rejects sources with declaration findings as unreliable baselines (exit 2). Inspect those sources individually.

**Migration.** JSON report v5 uses SG011 for `conflicting_declaration`. In report v4 SG011 meant `provides_changed`, which is now SG013. Rust callers matching the `Finding` enum should handle the new variants. Repeated targets survive parsing so inspection can show every slot.

## What changed in the replay

We built the RC7 core from commit `c5e4372` and the local RC8 candidate on Windows. The same Rust [batch driver](../validation/phase21_batch.rs) ran the two cores on saved inputs and outputs. This tests verifier behavior on fixed documents. It does not retest current versions of the merger tools.

The replay covered 12,366 ordered triples. It included the early regression and identity cases, both 945-case studies, 2,600 Phase 15 cases, the Phase 17 and 19 matrices, and sbomasm development variants. Repeated projects, both input orders and intermediate merger builds contribute multiple observations.

The [separate Python checker](../validation/phase21_oracle.py) grouped raw rows and labeled all relevant JSON pointers. Scoring required the correct code, source reference, relation, target and pointers where applicable.

| Finding | Historical groups matched | Targeted groups matched |
| --- | ---: | ---: |
| SG010 | 36 | 400 |
| SG011 | 414 | 400 |
| SG012 | 6 | 400 |

RC8 matched all 456 historical groups in 88 outputs. Ten files moved from Review to Inconsistent. Six former input errors now yield an Inconsistent report with graph evidence. The other 72 affected files received more specific findings without a change in verdict. In 30 of these cases, the verifier also reported duplicate inventory IDs. None of the 12,278 declaration-negative cases gained a declaration alert.

Across 12,360 cases that both versions could score, compact comparison digests agreed for the existing findings, mappings, coverage, relationships, skipped links, module evidence and coordinate changes. No previously passing output became a failure. The strict graph policy still blocks 82 of the 200 clean Phase 15 merges.

On the Phase 15 corpus, a separate comparison of the candidate's source role, change direction and versioned package URL against the frozen labels matched all 11,883 path changes. None of the 600 path-negative controls gained an unexpected path flag.

The [targeted generator](../validation/phase21_cases.py) used ten edits on each of 200 clean Phase 15 merges. For each relation it injected a duplicate row, a conflicting explicit list and repeated targets. The four negative cases tested permutations, separate relations and omitted versus empty lists. The generator assigned the expected locations before verification. The scanner independently checked them. All 1,200 positives matched and none of the 800 controls raised one of these three findings.

These controls isolate row diagnostics. Other graph or identity findings can still be present. The zero observed false positives apply to the specified rules and tested cases. They do not establish that every differing set of targets represents an unintended change, or that the verifier will perform identically on unseen projects.

## Replay instructions

Use disposable checkouts of RC7 and the candidate. In each, copy the candidate's `validation/phase21_batch.rs` to `crates/sbomguard-core/examples/phase21_batch.rs`, creating the directory if needed. Build with `cargo build --locked --release -p sbomguard-core --example phase21_batch`. Keep the two executables separate.

With Python 3.11 or later, run the [replay script](../validation/phase21_replay.py) from the candidate repository. Use fresh destination directories.

```sh
python -B validation/phase21_replay.py RC7_BINARY RC8_BINARY results --phase15 PHASE15_WORKSPACE
python -B validation/phase21_replay.py RC7_BINARY RC8_BINARY archive-results --plan plan.json
```

The first command needs the [Phase 15 inputs and controls](../validation/phase15-replay.md). The second accepts a JSON array of entries of the form `["study","case",["a.json","b.json","merged.json"]]`, with paths relative to the plan. The complete historical archive stays local. For a small replay, use the three files in [the example](../examples/phase21/). The [scorer](../validation/phase21_score.py) compares the two reports and the independent labels. In the historical CSV the four policy digits give default, strict, graph and assembly exit codes in order.
