# Frozen study corpus

Source: local SBOMGuard research session, 22 December 2026 (Pakistan time). The source inventories are synthetic. The joined files are actual captured command outputs. All use CycloneDX JSON 1.6. No Python findings file supplies expected answers.

## Directories

- inputs contains 8 pairs of files named a.cdx.json and b.cdx.json.
- out contains 112 observed files. For example, reuse-id/asm-flat-ba.json came from sbomasm flat with B first and A second.
- control contains two inputs plus six outputs testing same-PURL, different-name builds based on [sbomasm PR 366](https://github.com/interlynk-io/sbomasm/pull/366).
- The repeat study produced matching normalized findings and is excluded to avoid counting duplicates.

## Modes

| File prefix | Release | Mode |
|---|---|---|
| cdx-flat, cdx-hier | [CycloneDX CLI 0.33.1](https://github.com/CycloneDX/cyclonedx-cli/releases/tag/v0.33.1) | Default, hierarchical |
| asm-flat, asm-hier, asm-assembly | [Interlynk sbomasm 2.1.3](https://github.com/interlynk-io/sbomasm/releases/tag/v2.1.3) | Flat, hierarchical, assembly |
| ev-flat, ev-hier | [Festo cdx-ev 1.2.8](https://github.com/Festo-se/cyclonedx-editor-validator/releases/tag/v1.2.8) | Default, hierarchical |

## Expectations per input order

| Fixture | Inconsistent modes | Review modes |
|---|---|---|
| reuse-id | cdx-flat, all three asm modes | None |
| nested | All three asm modes | None |
| fanout | asm-hier | asm-flat, asm-assembly, ev-flat, ev-hier |
| shared-root | asm-hier | None |
| shared-child | asm-hier | None |
| same-ref | asm-hier | None |
| separate | None | None |
| versions | None | None |

All other combinations pass. Both orders have the same verdict, but the affected component can change with order. The shared-root pair is based on [sbomasm issue 389](https://github.com/interlynk-io/sbomasm/issues/389).

Across both orders the main matrix yields 82 pass, 22 inconsistent and 8 review. The six additional controls should all pass. These counts describe the test design, not an estimated error rate in real projects.

## Extending the corpus

1. Preserve these historical files. Use a new versioned subdirectory for any new merger releases.
2. Add synthetic, redistributable inputs with a small hand-checkable graph. Record the exact merger version, flags and input order. Keep raw output, including identifiers and nested objects.
3. Specify expected affected nodes and relationships separately from the checker. Include a clean example and a changed example. For a new fixture add an explicit scenario in the Rust tests.
4. Run the workspace checks. If a historical assertion changes, investigate the discrepancy rather than refreshing expected output. The test suite never sends files anywhere.
