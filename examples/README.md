# Reading an SBOMGuard report

[Install the CLI](../README.md#check-your-own-merge) and run these commands from the repository root. The examples use synthetic inventories. The directory numbers match the studies that introduced them.

## Trace a dependency

```sh
sbomguard verify examples/phase04/a.json examples/phase04/b.json examples/phase04/merged.json --html > report.html
```

Open `report.html` and follow the two paths to `receipt`. Each source calls its transport library `tx`. That ID is local to its document. The [merged inventory](phase04/merged.json) gives each copy its own ID.

- [Checkout](phase04/a.json) originally reached `receipt` through `tx`. Its merged copy, `tx-1`, has no dependencies. **SG009** reports the lost path.
- [Catalog](phase04/b.json) originally stopped at `tx`. Its merged copy, `tx-2`, now depends on `receipt`. **SG008** reports the new path.

This explains how the report can show three preserved package links and two changed paths. The library names on the links match, but the application that reaches the final package changed.

## Reproduce a redirected link

Two source documents can also use one ID for entirely different packages. In this [captured merge](../tests/fixtures/out/reuse-id/asm-flat-ab.json), both utilities survive but both features point to `util-b`.

```sh
sbomguard verify tests/fixtures/inputs/reuse-id/a.cdx.json tests/fixtures/inputs/reuse-id/b.cdx.json tests/fixtures/out/reuse-id/asm-flat-ab.json
```

Expect exit 1. **SG005** identifies the changed destination of `feature-a`. Compare the [original dependency](../tests/fixtures/inputs/reuse-id/a.cdx.json) with the [reverse input order](../tests/fixtures/out/reuse-id/asm-flat-ba.json). The [regression test](../crates/sbomguard-core/tests/regression.rs) checks both merger orders separately.

## Choose another example

| Question | Inputs | What to look for |
| --- | --- | --- |
| Can a graph preserve all links and still have broken rows? | [Repeated rows and targets](phase21/) | Inspect `merged.json` for SG010, SG011 and SG012. The [report guide](../docs/phase-21.md) explains the JSON pointers and policies. |
| Can two builds share a package URL? | [Ambiguous runtime](phase03/) | SG007 lists two candidates. Compare the hashes with `sbomguard inspect examples/phase03/merged.json --json`. |
| Can one link change while another is uncertain? | [Partial comparison](phase06/) | SG005 reports a redirect. Six of eight link occurrences were checked. |
| Can I supply an identity match? | [Explicit mapping](phase07/) | Compare the result with and without `--mapping examples/phase07/mapping.json`. |
| What happens when two applications share a file? | [Shared lockfile](phase10/) | The portal reaches the queue and the worker reaches the layout. |
| Can I reproduce the npm scope collision? | [Scoped and unscoped packages](../docs/sbomasm-namespace.md) | Merge the inputs with sbomasm 2.1.3 and check for a missing package. |

## Using SBOMGuard in CI

`verify` returns **0** for Pass or an allowed Review, **1** for Inconsistent or a blocked Review, and **2** for invalid input or usage. The policy changes the exit decision. The findings remain available.

| Policy | When a Review is allowed |
| --- | --- |
| Default | Always |
| `--strict` | Never |
| `--strict=graph` | Only identity uncertainty remains and the declared graph is verified unchanged. |
| `--strict=assembly` | Also accepts omitted empty leaf lists under a verified two-root wrapper. For [unreferenced flat metadata](../docs/phase-24.md), every original row must remain. |

Two copies of a versioned npm library within one source can have distinct installation paths. [Compare an unchanged merge with a redirect](../docs/phase-22.md) to see how the graph policies use those declarations. Both copies stay under identity review.

Repeated PyPI libraries can also pass the graph check when each copy has the same incoming and outgoing references in its own document, the counts agree, and the declared graph is preserved. The report leaves the copies unassigned.

Try the same wrapper under both policies.

```sh
sbomguard verify examples/phase13/a.json examples/phase13/b.json examples/phase14/wrapped.json --strict=assembly --json
sbomguard verify examples/phase13/a.json examples/phase13/b.json examples/phase14/wrapped.json --strict=graph --json
```

Both report Review. The first exits 0 and the second exits 1. Check `decision.reason` to see why. Inspect `coverage`, `skipped_links` and each module's skip reason if your workflow requires complete comparisons. Reports can contain private package names and paths. Review them before sharing.

[Research and limitations](../docs/README.md) · [More captured merges](../tests/fixtures/README.md) · [Report a discrepancy](../SECURITY.md)
