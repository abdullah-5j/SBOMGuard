# Phase 07 · Context-aware component identity

**34 of 36 planted changes identified automatically**, compared with 32 in Phase 06. The two gains came from the same npm application. All 32 earlier detections survived. No supplied mapping contributed to the automatic score.

## 1. Decide when to assign a component

A merger may rewrite a local `bom-ref`, omit an empty group or preserve two different builds under the same package URL. The [resolver](../crates/sbomguard-core/src/context.rs) starts with the Phase 06 candidate set. Existing exact and shared package checks still run first.

For an ambiguous package, the resolver needs one source occurrence and a unique compatible output candidate for automatic selection. It checks both local references, competing claims and contradictory identity evidence. A conflicting version, PURL qualifier, subpath, CPE or digest rules out a match. An exact normalized PURL must agree, plus one of the following.

| Additional evidence | Conditions |
|---|---|
| Metadata root | Both definitions are at `/metadata/component` and their entire package keys agree. |
| Containment | Package keys agree and the entire nonempty chain of containing components matches independently, with unique exact anchors at every level. |
| Digest | The components share a declared digest of at least 256 bits, excluding MD5 and SHA-1. This allows compatible metadata enrichment. |

A matching root role or parent chain supports correspondence within the merge. It cannot prove byte-for-byte build identity. Digest evidence comes from the documents. SBOMGuard does not download or hash the underlying artifacts.

## 2. Keep graph evidence independent

The report counts incoming and outgoing `dependsOn` neighbors with independently established identities. Those counts never select a winner. Suppose an application was supposed to use build B, yet its merged link points to build A. Picking A because it has the same caller would make the redirect disappear.

The resolver preserves all candidates and the original documents. For a selected component with a different package key it projects that output occurrence onto the source key during graph comparison. Remaining ambiguous neighborhoods still receive partial coverage under the [Phase 06 rules](phase-06.md).

## 3. Read or supply a mapping

From the extracted Windows package, run the two checks below.

```powershell
$files = @("examples/phase07/a.json", "examples/phase07/b.json", "examples/phase07/merged.json")
.\sbomguard.exe verify @files --html | Set-Content phase07.html -Encoding utf8
.\sbomguard.exe verify @files --mapping examples/phase07/mapping.json --json
```

The first command automatically associates gateway with the rewritten metadata root and reports the change from codec to cache (SG005). Transport has a matching caller and no independent anchor. Its links remain under review (SG007). The second command supplies [the example assignment](../examples/phase07/mapping.json), allowing all direct declarations to be checked. Both checks exit 1 for the redirect.

JSON report version 3 adds `contextual` and `supplied` mapping statuses. Inspect `mappings[].selected` for the chosen output pointer and `evidence` for each evaluated candidate. Earlier statuses can have a null selection. A null `blocked_reason` only indicates that the candidate cleared the conflict checks. It can still lack positive evidence or have competitors.

Use an independent build manifest or merger trace for the optional JSON array. Each item specifies `source` (`source_a` or `source_b`), `source_pointer`, `source_ref`, `merged_pointer` and `merged_ref`. The original candidate must be compatible and must share a normalized PURL or a qualifying digest. Unknown fields, stale pointers or IDs, duplicate assignments and conflicting evidence cause an input error (exit 2). The checker cannot establish the truth of an operator assertion. Keep the mapping tied to the exact input files.

Rust callers can use `reconcile_with_hints` or `reconcile_documents_with_hints` with a slice of `MappingHint`. Existing entry points perform automatic comparison only.

## 4. Score the same experiments

The [paired ledger](../validation/phase07-comparison.json) contains both executable hashes and all 50 output hashes. RC2 and RC3 read each identical file before the next mutation. The [audit](../validation/identity.py) checks each output hash and RC2 result against the earlier ledger. Twelve inventories have a declared dependency to mutate. Each contributes one deletion, one redirect and one dangling target. All 14 inventories contribute clean controls.

| Change | Phase 06 | Phase 07 | Gain |
|---|---:|---:|---:|
| Deleted link · SG004 | 10/12 | 11/12 | +1 |
| Redirect · SG005 | 10/12 | 11/12 | +1 |
| Dangling reference · SG002 | 12/12 | 12/12 | 0 |
| Exact detections | 32/36 | 34/36 | +2 |
| Any hard finding | 33/36 | 35/36 | +2 |
| Clean Pass / Review / Inconsistent | 9 / 5 / 0 | 10 / 4 / 0 | |

Exact detection rose from 88.9% to 94.4%, a gain of 5.6 percentage points. Credit requires an Inconsistent verdict, the expected code and the changed IDs and declaration pointers, including the replacement on a redirect. A generic warning earns no credit.

Both gains came from `npm-integrity`. The unversioned root retained its full normalized package key and metadata role. The missing and redirected links became checkable even after the original edge disappeared.

Both misses came from `npm-local`. Its placeholder target has no independent anchor. Deletion yielded SG007. Redirection yielded SG006 and SG007, identifying only the added edge. In a **separate assisted run**, the generator's known target placement allowed both changes to be identified. This shows what trusted provenance can recover.

## 5. Check for wrong matches

- **Known placements.** The generator appends companion components without moving the originals. All four new automatic selections match the original source pointer. They cover one distinct metadata root in the clean case and three mutations.
- **Constructed cases.** The [identity ledger](../validation/phase07-identity.json) records three correct selections and 14 expected non-selections. These include a changed parent, conflicting qualifiers or digests, competing occurrences, misleading incoming and outgoing links, and reversed order. The [Rust tests](../crates/sbomguard-core/tests/phase07.rs) exercise mapping validation and graph behavior.
- **Archived mergers.** The [42 stored outputs](../validation/phase07-study.json) retained every prior verdict, with 20 Pass, 14 Inconsistent and 8 Review. In six Trivy and cdxgen12 combinations, SG007 counts fell from 283 to 11 each. The 1,632 selections represent 272 distinct raw signatures repeated across modes and input orders. The audit checked type, name, version, PURL, local ID and full digest set directly in the source and output objects. Agreement corroborates the match but cannot establish independent provenance.

The same corpus informed development. The changes share inputs, and the new automatic gains depend on one application. These observations do not estimate a general false-match rate. See [reproduction instructions](../validation/README.md) to rerun or extend the controls.
