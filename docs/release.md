# Preparing a candidate

This repository is staged locally for evaluation. Cargo publication remains disabled. The manual GitHub Actions workflow builds an artifact on Windows. It has read-only repository permissions and no release or publishing step. Remote CI has not been verified in this local exercise.

## Build on Windows x64

Use stable Rust with the MSVC target, Cargo, rustfmt, Clippy and the Rust library copyright files, plus Python 3.11 or newer. From the root of a reviewed checkout run the following.

```powershell
. ./scripts/Use-Rust.ps1
./scripts/check.ps1
python scripts/package.py dist/candidate
Get-FileHash -Algorithm SHA256 dist/candidate/*.zip
Get-Content dist/candidate/SHA256SUMS.txt
```

The destination must be new. Compare both digests to the checksum file. The script creates source and Windows binary archives, includes third-party dependency notices with the binary, checks ZIP integrity and runs the extracted demonstration. The source ZIP uses an explicit allowlist, which should be updated alongside new source files. The binary includes all example directories. The source checkout includes the historical synthetic fixtures.

## Before publishing

- Review license and attribution. Original code is MIT, copyright 2026 Muhammad Abdullah. External dependencies and external SBOMs retain their respective terms.
- Check the public repository name and intended owner. Review the source archive contents for local-only files. Keep downloaded third-party inventories and raw external outputs out of the repository.
- Confirm tests on Windows and Linux, run the [public-data study](../validation/README.md), and reproduce the [CLI benchmarks](../benchmarks/README.md). Inspect all changes against the recorded data.
- Confirm the version in Cargo.toml, Cargo.lock, CLI output, changelog and tag. Include known limitations, unsigned status and SHA-256 values with any published asset. Hashes check byte integrity. They do not authenticate a publisher.
- Configure private issue reporting before announcing a public support channel. Publish only after maintainer review. No remote or tag is required for local packaging.
