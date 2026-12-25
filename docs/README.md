# Research and implementation

Start with the [final holdout](phase-25.md) and [paper](../paper/SBOMGuard-1.0.0.pdf). They explain the evidence behind 1.0.0 and how a correct path report can still leave a merge under review.

The [Phase 24 replay](phase-24.md) compares RC9 and RC10 on 20,066 cases. It explains the Python root and assembly checks and follows 12 lost package URL qualifiers through two sbomasm builds.

The [Phase 23 holdout](phase-23.md) tests frozen RC9 on 250 new projects. It covers 3,000 controlled mutations, 900 controls and 1,800 real merger outputs. The report separates missed path changes, incorrect assignments and CI failures.

The [Phase 22 replay](phase-22.md) checks which identity reviews can safely pass a graph-only CI gate. Try redirecting a dependency between two installed copies of a single npm version.

The [Phase 21 replay](phase-21.md) compares RC7 and RC8 on repeated dependency rows and targets. It includes a small reproducible example and the JSON v5 migration notes.

SBOMGuard asks whether the same applications still reach the same packages after two SBOMs are merged. A package can survive in the inventory while a dependency points to the wrong build or moves to another application.

[Read the four-page paper](../paper/SBOMGuard-RC7.pdf) · [Run the examples](../examples/README.md) · [Cite the software](../CITATION.cff)

## Evidence from real mergers

Start with the [npm scope collision](sbomasm-namespace.md). The example uses two small files and explains why reversing the order of two libraries changes which package disappears.

The [cross-ecosystem study](phase-09.md) compared outputs from three mergers. The [independent holdout](phase-11.md) tested a frozen verifier on new inputs. The [later comparison](phase-13.md) covered 100 more SBOMs from multiple generators. These studies record specific tool versions and policies.

## How reliable are the results?

The [RC7 holdout](phase-15.md) used 150 previously unseen projects. We introduced known changes so we could count missed paths and false alarms. It also measured how often the verifier left a build unresolved and how many clean merges strict mode blocked.

To check the published totals, run this from the repository root with Python 3.11 or newer. The script uses the standard library and the checked-in data.

```sh
python -B validation/audit15.py
```

The audit recounts the labels and results. Regenerating the inputs and checking the original path evidence are separate steps in the [replay guide](../validation/phase15-replay.md). See [all reproduction instructions](../validation/README.md) and [benchmark methodology](../benchmarks/README.md).

## How the verifier works

- **Component identity.** [Build ambiguity](phase-03.md), [contextual evidence](phase-07.md) and [digest survival](phase-08.md) explain when a match is justified and when to leave it unresolved.
- **Dependency paths.** [Following JSON references](phase-04.md), [partial comparisons](phase-06.md) and [shared components](phase-10.md) explain which relationships can still be checked with incomplete evidence.
- **Changes between releases.** [Early validation](phase-05.md), [root matching](phase-12.md) and [isolated roots and RPM epochs](phase-14.md) document changes on previously studied cases. Replaying known cases measures the effect of a fix. The holdouts test how well the verifier works on new projects.

The numbered reports describe the version tested at the time. For current CLI behavior, use the [examples and CI guide](../examples/README.md). For implementation details, start with the [reader](../crates/sbomguard-core/src/document.rs), [identity resolver](../crates/sbomguard-core/src/context.rs), [graph comparison](../crates/sbomguard-core/src/reconcile.rs) and [report types](../crates/sbomguard-core/src/report.rs).
