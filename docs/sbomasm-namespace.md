# npm scope collision in sbomasm 2.1.3

Two npm packages can share a short name and version while belonging to different namespaces. In this test, sbomasm keeps the first package, drops the second and redirects its references. The example uses synthetic version numbers and contains no downloaded packages.

[Upstream issue #393](https://github.com/interlynk-io/sbomasm/issues/393) includes the two input files and the dependency entry produced by the merger.

## Reproduce from the repository root

Use an empty output location and the pinned sbomasm 2.1.3 executable. Run the following in PowerShell.

```powershell
sbomasm version
sbomasm assemble -n aggregate -v 1.0.0 -t application -e 1.6 -o merged.json -f examples/phase14/a.json examples/phase14/b.json
sbomguard verify examples/phase14/a.json examples/phase14/b.json merged.json
```

[Source A](../examples/phase14/a.json) declares the chain below. [Source B](../examples/phase14/b.json) contributes another application root.

```text
Expected    a -> @jest/expect@1.0.0 -> expect@1.0.0
Observed    a -> @jest/expect@1.0.0 -> @jest/expect@1.0.0
```

The flat output loses `pkg:npm/expect@1.0.0`. SBOMGuard RC7 exits 1 with SG003 for the missing component, SG005 for an inferred target substitution and SG009 for the lost path. Reverse the two source components in A while retaining their IDs to change which package survives. Use `-a` instead of `-f` for assembly mode or omit both for hierarchical mode.

## What explains it

In [the pinned Go source, lines 49–76](https://github.com/interlynk-io/sbomasm/blob/ec861eedc240d4292e5d7929403499d318be4631/pkg/assemble/cdx/uniq_comp_service.go#L49-L76), the lookup key combines lowercased component type, short name and version. It omits group and PURL. On a hit, the code maps the later reference to the earlier component before reserving a fresh ID. In this fixture both keys are `library-expect-1.0.0`.

We checked the version output against commit `ec861eedc240d4292e5d7929403499d318be4631`. The [source module](https://proxy.golang.org/github.com/interlynk-io/sbomasm/v2/@v/v2.1.3.zip) had SHA-256 `1c1b2ffb20c21d66269d913f2d0ab688af4d8979e34d5a08daa8cfb2bae063ed`. The counts below refer to that release. We also reproduced the self-reference on [commit `3d67952`](https://github.com/interlynk-io/sbomasm/commit/3d67952603b4448f45a85177b49f8678ce9f43f8).

## Controlled checks

Each variant ran in three modes and both input orders. All inputs passed CycloneDX 1.6 schema checks. All merger processes exited zero.

| Variant | Runs | Result |
|---|---:|---|
| Scoped first, unscoped first, or two different scopes in one document | 18 | One distinct PURL lost and one self-link created per run |
| Packages split across documents | 6 | One PURL lost per run. Four redirected paths and two hierarchical outputs with duplicate IDs |
| Different version or different type | 12 | Both PURLs preserved |
| Same coordinate in two sources | 6 | No distinct PURL lost. Two hierarchical outputs with duplicate IDs |

The four duplicate-ID outputs are excluded from path comparisons. A repeated PURL alone does not determine whether two builds are interchangeable. See the [42 runs](../validation/phase14-namespace.json) and [probe](../validation/phase14_namespace.py).

## Real outputs and a proposed regression test

Across 17 npm sources, the scoped package preceded its unscoped counterpart. In each of 102 output cases, the scoped PURL survived and the unscoped one disappeared. The 34 cases per mode reflect repeated input orders. This explains 102 of the 120 observed path losses. The [correlation ledger](../validation/phase14-guards.json) records source IDs and the number of unscoped occurrences, including repeated builds.

An upstream regression test could require both distinct PURLs and the original directed edge to survive both orders. A merger should distinguish conflicting canonical PURLs and preserve namespace in any structured fallback key. Ambiguous build evidence merits a separate decision. This investigation covers inventory and link fidelity. It makes no claim about exploitability or installed software.
