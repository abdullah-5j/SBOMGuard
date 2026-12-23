# Phase 08 · How much does a surviving digest help?

**SBOMGuard RC3 identified 1,000 of 1,000 controlled changes on 100 previously unused Maven Central inventories. RC2 identified 760 on exactly the same files.** The two versions used identical evidence criteria. The 24 percentage point increase applies to this experiment, which deliberately drops supplemental hashes while keeping SHA-256. The earlier 36-case study used a different design.

## Study population

We searched the [Maven Central index](https://search.maven.org/solrsearch/select?q=l%3Acyclonedx&rows=20&wt=json) for published CycloneDX classifiers, then retrieved release artifacts directly from Maven Central. See the [CycloneDX Maven plugin](https://github.com/CycloneDX/cyclonedx-maven-plugin) for the classifier convention. No project build code ran. The [manifest](../validation/phase08-sources.json) pins every URL, version, byte count, VCS label and SHA-256. The [protocol](../validation/phase08-plan.md) fixes the intervention and scoring rules.

The sample contains 100 distinct files and Maven artifacts, 5,642 component occurrences including roots and 13,361 direct dependencies. Inventories range from 4 to 307 nodes and from 4 to 733 links. The median is 40 nodes and 94 links. The source file hashes and declared repository identifiers are new relative to the earlier SBOMGuard corpus. Transitive dependencies overlap.

Each document passed the pinned CycloneDX 1.6 JSON schema check. Selection required resolvable references, a flat inventory, enough links for four distinct edits and a target with a PURL, SHA-256 and another digest. That excludes sparse or poorly documented inventories. We normalized declared GitHub or Apache GitBox VCS paths to one identifier per repository. The 100 identifiers span 29 owner labels, with 64 under Apache and 33 artifacts in the Maven plugins group. Some VCS labels come from a parent POM. For example, the ORC tools artifact names the Apache Maven parent in its VCS metadata. Repository identifiers cannot establish statistical independence.

## What changed in each file

1. Preserve the published document as source A. Choose one dependency target deterministically using the source digest. Make a synthetic one-component source B with the same PURL, version and name and a deliberately different SHA-256. No artifact bytes are manufactured or inspected.
2. Combine both inventories, shuffle components, assign fresh local references, translate the dependency links and keep only SHA-256 on the original target. The other build stays present. Record the expected source-to-output placements before invoking either CLI. The comparison has no supplied mapping.
3. Run one clean control. On three different real edges perform a deletion, a redirect and an undefined reference separately. Reset to clean for each edit. For 280 ordinary redirects another real destination was available. Twenty used the companion because the caller already depended on every eligible real alternative.
4. On a fourth edge redirect the caller to the second build of its original dependency. Across all documents that gives 400 original edges and 1,000 distinct edited outputs. Only this step and step 3 enter the detection denominator.

Each verifier gets credit for an Inconsistent verdict and the exact diagnostic with the expected evidence. SG004 requires the original relationship. SG005 requires the old and new relationships, with the expected document roles, IDs, definition pointers and declaration slots. SG002 requires the missing ID and its exact pointer. A warning or added link alone earns no credit.

| Mutation | RC2 · Phase 06 | RC3 · Phase 07 | Additional exact detections |
|---|---:|---:|---:|
| Deleted dependency | 280/300 | 300/300 | 20 |
| Redirected dependency | 180/300 | 300/300 | 120 |
| Undefined reference | 300/300 | 300/300 | 0 |
| Redirect to alternate build | 0/100 | 100/100 | 100 |
| **Exact detections** | **760/1,000** | **1,000/1,000** | **240** |
| Any hard finding | 970/1,000 | 1,000/1,000 | 30 |

Every RC3 mutation had the single expected diagnostic. Coverage was partial on the 300 dangling references because the new target could not resolve. The other 700 comparisons had complete direct coverage. Both versions accepted every input. RC2 returned Review on all 100 clean controls. RC3 passed all 100 with full direct coverage.

## One example to inspect

The first record is [Maven Surefire Report Plugin 3.6.0-M1](https://repo.maven.apache.org/maven2/org/apache/maven/plugins/maven-surefire-report-plugin/3.6.0-M1/maven-surefire-report-plugin-3.6.0-M1-cyclonedx.json). The edit on its fourth selected edge redirects the link at `/dependencies/60/dependsOn/8` from the original XZ 1.9 build to a second build with the same package URL. RC2 reported SG007 and SG006. RC3 matched the surviving SHA-256 and reported SG005. The [ledger](../validation/phase08-results.json) retains the IDs and pointers for both ends.

## Incorrect selections and abstentions

A false match means an automatic assignment to a different output pointer or ID than the generator recorded. The scorer checks every exact and contextual assignment and flags duplicate use of a selected output. It counts unassigned occurrences separately.

| Separate evaluation | Observed RC3 behavior |
|---|---|
| 100 controls and 1,000 edited outputs | 0 incorrect selections among 62,062 exact and 1,100 contextual decisions |
| Clean controls alone | 5,742 placements, including 100 contextually matched targets covering 89 distinct PURLs |
| 200 ambiguity probes | 200 SG007 reviews, 0 assignments of the unsupported target |
| 50 additional clean two-inventory merges | 50 Pass, 0 incorrect selections among 3,584 individual assignments |

The 63,162 primary assignment observations repeat the same 5,742 placements 11 times. Both RC2 and RC3 made zero observed incorrect selections. RC2 abstained on all 100 focal targets in clean controls.

**What happens when hashes disappear?** In a separate probe we removed all digest evidence for the focal dependency in source A. The merged output remained identical. RC3 declined to choose between the builds both when the link was intact and when it had been redirected. This avoided false assignments but left all 100 redirects in this probe unconfirmed. Those outcomes are excluded from the 1,000-edit score.

**What happens when both sources are real?** After the primary run we paired all 100 documents without replacement, greedily preferring high shared PURL counts. We retained all occurrences, moved the second root into the inventory and rewrote IDs and references. Forty-nine pairs shared PURLs. The verifier grouped 2,058 occurrences under shared keys, so the individual assignment denominator excludes them. These clean outputs are constructed unions. No third-party merger was invoked.

## Evidence and limitations

The [audit](../validation/phase08-audit.json) reconstructs expected edge multisets from the two inputs, checks the clean definitions, validates control schemas, checks every change against its label and verifies the ambiguity probes. A second replay matched the full ledger and audit. Five negative-control tests exercise the scorer, including incorrect local IDs, pointers, document roles and mistaken assignments.

The unchanged Phase 07 engine was evaluated on a selected JVM corpus that strongly favors the surviving-digest rule. Results do not estimate performance on arbitrary SBOMs, other ecosystems, broken source documents, malicious metadata or genuinely indistinguishable artifacts. This study measures declared relationships and component correspondence. It cannot verify that the declared hashes describe real binaries.

## Reproduction

From the source root or the extracted study kit, provide the Windows x64 RC2 and RC3 executables used in Phase 07. Their expected SHA-256 values appear in `validation/phase07-comparison.json`. The audit checks those exact hashes. The paired scorer can also compare locally rebuilt binaries against the recorded outcomes.

```powershell
$rc2 = "C:\path\to\rc2\sbomguard.exe"
$rc3 = "C:\path\to\rc3\sbomguard.exe"
python -m venv .venv
$py = ".venv/Scripts/python.exe"
& $py -m pip install -r validation/requirements.txt
& $py -B validation/test_phase08.py
& $py -B validation/phase08.py $rc2 $rc3 validation/cache08 replay.json --download --check
& $py -B validation/phase08_audit.py $rc3 validation/cache08 replay.json audit.json
& $py -B validation/render08.py phase08.html
```

The first run downloads the 100 inventories and three schema files. Omit `--download` for a cached retry. The renderer uses the checked-in results. The study kit contains the manifest and measured data. Original third-party documents remain in the local cache under their existing terms.
