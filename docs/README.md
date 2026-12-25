# Research and implementation

[Paper (PDF)](../paper/SBOMGuard-1.0.0.pdf) · [CLI examples](../examples/README.md) · [Study archive](../validation/README.md) · [Cite SBOMGuard](../CITATION.cff)

## How reliable is version 1.0.0?

The [final evaluation](phase-25.md) tested frozen RC10 on 100 previously unused projects. The v1.0.0 build produced the same reports and policy decisions across all 2,280 cases.

SBOMGuard detected all 7,254 controlled path changes and all 26 losses in the merger outputs. It raised no extra path alerts in this sample. A correct report can still leave a merge under review. Graph mode blocked 698 of 700 merger outputs with unchanged reachability. Assembly mode blocked 302.

To recount the published results offline, run this from the repository root with Python 3.11 or newer.

```sh
python -B validation/audit25.py
```

The audit checks the public case ledger and recorded hashes. The [replay guide](../validation/phase25-replay.md) explains which checks require the original inventories and reports.

## Evidence from real mergers

The [npm scope collision](sbomasm-namespace.md) uses two small files to show why reversing the order of two libraries changed which package disappeared. The [cross-ecosystem comparison](phase-09.md) and [multiple-generator study](phase-13.md) cover three mergers. Results apply to the versions tested.

## How the verifier evolved

- [RC10 replay](phase-24.md) recovered five path changes missed in the [RC9 holdout](phase-23.md) and investigated twelve lost package URL qualifiers.
- [Graph policies](phase-22.md) distinguish changes to npm installation paths from uncertainty about build identity.
- [Declaration checks](phase-21.md) explain repeated rows, conflicting target sets, duplicate targets and the SG011 migration in JSON v5.
- [RC7 holdout](phase-15.md) measured path detection, false alerts and review volume on 150 new projects. The [original paper](../paper/SBOMGuard-RC7.pdf) describes that earlier version.

## How the verifier works

- **Component identity.** [Build ambiguity](phase-03.md), [contextual evidence](phase-07.md) and [digest survival](phase-08.md) explain when a match is justified and when to leave it unresolved.
- **Dependency paths.** [Following JSON references](phase-04.md), [partial comparisons](phase-06.md) and [shared components](phase-10.md) explain which relationships can still be checked with incomplete evidence.
- **Changes between releases.** [Early validation](phase-05.md), [root matching](phase-12.md) and [isolated roots and RPM epochs](phase-14.md) document changes on previously studied cases. Replaying known cases measures the effect of a fix. The holdouts test how well the verifier works on new projects.

The numbered reports describe the version tested at the time. For current CLI behavior, use the [examples and CI guide](../examples/README.md). For implementation details, start with the [reader](../crates/sbomguard-core/src/document.rs), [identity resolver](../crates/sbomguard-core/src/context.rs), [graph comparison](../crates/sbomguard-core/src/reconcile.rs) and [report types](../crates/sbomguard-core/src/report.rs).
