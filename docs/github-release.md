# SBOMGuard 0.1.0-rc.7

SBOMGuard compares two CycloneDX 1.6 SBOMs with their merged output. Trace lost dependencies, unexpected routes, missing components and uncertain build identities back to the declarations that produced them.

## Highlights

- Evidence for previously isolated file roots and matching RPM epoch declarations.
- Two opt-in graph policies for CI with explicit reasons and a retained Review verdict.
- A [minimal npm scope collision](sbomasm-namespace.md) reproduced against sbomasm 2.1.3.
- A [four-page research preprint](../paper/SBOMGuard-RC7.pdf) and a [public recount](../validation/phase15-replay.md).

## Evaluation

Frozen RC7 detected 11,883 of 11,883 labeled path changes in 2,000 controlled mutations using 150 held-out projects. No path alerts appeared on 600 negative controls. We observed zero wrong assignments in 1,004,421 explicit placements. Assignment coverage was 96.55%. The two graph policies each blocked 82 of 200 clean unions.

This study measures controlled changes on eligible Go, npm, Python and Rust inputs. Earlier real merger observations are reported separately. The tool cannot establish the identity of an ambiguous build or the completeness of a source SBOM.

## Try the Windows candidate

Extract the unsigned Windows x64 ZIP, open PowerShell in the extracted folder and run the following.

```powershell
.\sbomguard.exe --version
.\sbomguard.exe verify examples/phase04/a.json examples/phase04/b.json examples/phase04/merged.json
```

Expect Review with SG008 and SG009. Add `--strict` to block reviews or `--json` for structured evidence. See [the README](../README.md) for the Rust source build, policy choices and coverage limits. Compare the downloaded ZIP to its accompanying SHA256SUMS.txt. The checksum verifies file integrity and does not establish publisher identity.
