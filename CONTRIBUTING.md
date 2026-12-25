# Contributing to SBOMGuard

Start with a [working example](examples/README.md). The [Rust library](crates/sbomguard-core/src/lib.rs) compares the documents. The [CLI](crates/sbomguard-cli/src/main.rs) handles file input, formatting and exit codes.

## Testing a change

1. Describe the source graph, observed output, expected verdict and why it should change.
2. Use synthetic data. Exclude customer inventories and private release metadata.
3. Add a test showing both the intended behavior and a clean comparison. Keep original study files unchanged. Follow the [fixture guide](tests/fixtures/README.md) for new cases.
4. Run the following checks and record the platform and Rust version.

```text
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

On Windows, `./scripts/check.ps1` runs the same checks with stable Rust, rustfmt and Clippy on your PATH.

## Building Linux and macOS archives

The [native release workflow](.github/workflows/native-release.yml) runs on new stable version tags. To rebuild an existing release from its tag using the packaging tools on main, run the following with GitHub CLI.

```sh
gh workflow run native-release.yml --ref main -f tag=v1.0.0
```

Replace the example tag with the intended release. Each native job checks the Rust host, runs the locked workspace tests, packages the release binary and executes the extracted demo. The [packager](scripts/native_release.py) checks the executable header and permissions. macOS uses an ad hoc signature without Apple notarization.

A separate job downloads all four archives and checks their hashes, source revision, Cargo.lock digest and compiler version. It publishes a workflow artifact named `verified-<tag>` for 14 days. The workflow has read-only repository permissions. Publication to GitHub Releases is a separate maintainer action.

Before attaching the four tarballs and `SHA256SUMS-unix.txt`, confirm their `build.json` commit matches the intended tag. In the extracted artifact directory, run `sha256sum --check --strict SHA256SUMS-unix.txt` on Linux or `shasum -a 256 -c SHA256SUMS-unix.txt` on macOS. After publication, download the assets again and repeat the check. The Windows and source ZIPs have their own checksum file.

## Building the Windows archives

To build the unsigned Windows x64 archives, use the MSVC toolchain and Python 3.11 or newer. Run `python scripts/package.py dist/candidate` with a new output directory. The script verifies the archived demo and writes SHA256SUMS.txt. Update the source allowlist when adding files.

## Research changes

Run `python -B validation/audit25.py` with Python 3.11 or newer to check the v1.0.0 holdout counts. CI also checks the earlier ledgers with `audit15.py`, `audit23.py` and `audit24.py`. Preserve the original release and locked study scripts when developing a new candidate.

Use [the replay instructions](validation/README.md) for changes to the external study. Keep the associated SHA-256 values and provenance for each input. Include performance measurements when changing graph traversal or matching. For sensitive issues see [SECURITY.md](SECURITY.md). Original code is licensed under [MIT](LICENSE).
