# Can a graph check pass while build identity is uncertain?

A project installs `format@1` in two places. Its application depends on the top-level copy. A merger rewrites both local IDs and points the application at the workspace copy instead. Checking the package name, version or PURL alone misses the redirect.

```text
                              unchanged     redirected
catalog ── dependsOn ──────── x             z

x   node_modules/format
z   packages/tool/node_modules/@org/alias
```

The [two merged files](../examples/phase22/) differ by one target. From the repository root, compare them with the same inputs.

```sh
sbomguard verify examples/phase22/a.json examples/phase22/b.json examples/phase22/merged.json --strict=graph --json
sbomguard verify examples/phase22/a.json examples/phase22/b.json examples/phase22/redirected.json --strict=graph --json
```

Both reports retain **Review**. The first command exits **0**. The second exits **1**. The difference appears in `decision.reason`. Use plain `--strict` when the pipeline requires every identity question to be resolved.

## How the policy decides

RC9 only considers this exception when SG007 is the sole kind of finding and there are no coordinate changes. The graph comparison runs separately from the identity resolver.

- Repeated copies must have the same versioned npm library coordinate and package evidence, equal counts and a single source inventory. A version may come from the component or PURL. The original PURL and component version fields must also survive the merge.
- Each copy needs one distinct relative `cdx:npm:package:path` value. A workspace prefix and an npm alias are allowed. Paths are compared literally and never opened. The graph check uses the package and path together to compare declarations, including both endpoints of `dependsOn` and `provides`.
- A single contextual candidate is eligible if its package is identical and the same graph comparison succeeds. An operator-supplied selection cannot justify this exception.
- The existing wrapper checks still apply. Only `--strict=assembly` tolerates a missing empty leaf declaration under a verified two-root wrapper. It still checks nonempty dependencies and explicit `provides` fields.

The installation path describes what the generator recorded. SBOMGuard cannot authenticate it or prove that two files contain identical bytes. It never uses a preserved edge to choose an identity. A graph-policy pass leaves ambiguous mappings, skipped links and the verdict intact.

## Replay of RC8 and RC9

Both candidates processed the same 14,366 saved triples, including 12,366 historical cases and 2,000 Phase 21 declaration cases. Each row counts a run. Some projects, merger variants and input orders occur repeatedly.

| Policy | RC8 exits 1 | RC9 exits 1 | Newly allowed |
| --- | ---: | ---: | ---: |
| Default | 4,151 | 4,151 | 0 |
| `--strict` | 13,226 | 13,226 | 0 |
| `--strict=graph` | 12,933 | 12,718 | 215 |
| `--strict=assembly` | 10,833 | 10,540 | 293 |

The 215 graph cases are included in the 293 assembly cases. An [independent comparison](../validation/phase22_audit.py) reconstructed nodes and relationships from the raw JSON for all 293. It found 215 exact comparisons after accounting for local IDs and verified wrappers. The other 78 differed only by 2,898 omitted empty leaf declarations. No previously allowed case became blocked.

**Phase 15.** Graph-policy blocks fell from 82 to 0 across 200 clean merges and from 78 to 0 across 200 unchanged wrappers. Of the 82 clean cases, 78 contained repeated npm copies and four had a single contextual selection. Both graph policies continued to block all 200 duplicate controls and all 2,000 mutations.

The [frozen labels](../validation/phase15-labels.json) matched all 11,883 path changes by source, direction and versioned package URL. There were no missing or extra path findings, including across 600 path-negative controls. A duplicate control can correctly fail the graph check without a path change.

**Other checks.** Verdicts, finding codes, structural evidence and compact evidence digests covering mappings, coverage, links and module comparisons agreed across the replay. The separate declaration labels matched 436 SG010, 814 SG011 and 406 SG012 groups. The 252 Phase 14 guards remained blocked.

**Additional controls.** For each of the 78 clean merges with repeated npm packages, we redirected one dependency to another copy, swapped paths, duplicated a path, removed a path value, repeated its property and added a provision. Both graph policies blocked all 468 altered cases and allowed all 78 clean cases with reversed input order.

We developed the rule using this corpus. This is a regression study on archived documents. It does not measure performance on unseen generators, rerun current merger releases or establish a population false-match rate.

## Reproduce the checks

Run `cargo test --locked -p sbomguard-core --test phase22` for the portable regression tests. The [fixtures](../examples/phase22/) are included in the source archive.

The full comparison requires the local Phase 21 archive. Build the [batch driver](../validation/phase21_batch.rs) as a temporary core example in each checkout following the [Phase 21 instructions](phase-21.md#replay-instructions). Use Python 3.11 or later with `packageurl-python`. In the commands below, ROOT holds the archived SBOMs, STUDY holds the Phase 21 plans, results and labels, and OUT is an existing empty directory. The targeted plan must reference the restored files under ROOT.

```sh
python -B validation/phase22_replay.py ROOT STUDY RC8_BINARY OUT/base.jsonl
python -B validation/phase22_replay.py ROOT STUDY RC9_BINARY OUT/next.jsonl
python -B validation/phase22_score.py STUDY OUT
python -B validation/phase22_audit.py ROOT STUDY OUT
python -B validation/phase22_guards.py ROOT STUDY RC9_BINARY OUT/guards.csv
```

The decision ledger records exit codes in default, strict, graph and assembly order. Use the same Rust toolchain for both builds and the archived comparison digests. The compact digests are intended for regression comparisons only.

