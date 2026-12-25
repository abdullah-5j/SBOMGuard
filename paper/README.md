# Do dependency paths survive an SBOM merge?

[Final holdout paper](SBOMGuard-1.0.0.pdf) · [Study protocol](../validation/phase25-plan.md) · [Audit notes](../validation/phase25-replay.md)

Muhammad Abdullah. Author-run evaluation of frozen RC10 on 100 new projects and the version-only transition to 1.0.0. This report has not been peer reviewed. Install the requirements below, then run `python -B validation/audit25.py` and `python -B paper/render_v1.py` from the repository root.

## Earlier RC7 study

[Download the preprint](SBOMGuard-RC7.pdf) · [Protocol](../validation/phase15-plan.md) · [Results](../docs/phase-15.md) · [Reproduction](../validation/phase15-replay.md)

Muhammad Abdullah, Verox. Independent technical report on SBOMGuard 0.1.0-rc.7. This preprint has not been peer reviewed or assigned a DOI.

The renderer reads the public ledger and checks the counts before laying out the four-page report. Run from the repository root in a Python virtual environment.

```sh
python -m pip install -r paper/requirements.txt
python -B paper/render.py
```

The structure follows [Cambridge International’s research report guidance](https://www.cambridgeinternational.org/Images/697359-2026-2028-syllabus.pdf#page=32) on organising an argument and using consistent references. The A4 typography and layout are independent design choices. The report has no institutional affiliation or endorsement.

Cite the software using [CITATION.cff](../CITATION.cff) and identify Phase 15 when referring to this experiment.
