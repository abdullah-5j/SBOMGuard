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

## Building the Windows archives

To build the unsigned Windows x64 archives, use the MSVC toolchain and Python 3.11 or newer. Run `python scripts/package.py dist/candidate` with a new output directory. The script verifies the archived demo and writes SHA256SUMS.txt. Update the source allowlist when adding files.

## Research changes

Run `python -B validation/audit25.py` with Python 3.11 or newer to check the v1.0.0 holdout counts. CI also checks the earlier ledgers with `audit15.py`, `audit23.py` and `audit24.py`. Preserve the original release and locked study scripts when developing a new candidate.

Use [the replay instructions](validation/README.md) for changes to the external study. Keep the associated SHA-256 values and provenance for each input. Include performance measurements when changing graph traversal or matching. For sensitive issues see [SECURITY.md](SECURITY.md). Original code is licensed under [MIT](LICENSE).
