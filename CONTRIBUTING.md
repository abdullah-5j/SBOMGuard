# Contributing to SBOMGuard

Keep each proposed change small enough to explain with an example. Begin with the [walkthrough](docs/phase-02.md).

1. Describe the source graph, observed output, expected verdict and why it should change.
2. Use synthetic data. Exclude customer inventories and private release metadata.
3. Add a test showing both the intended behavior and a clean comparison. Keep original study files unchanged. Follow the [fixture guide](tests/fixtures/README.md) for new cases.
4. Run the following checks and record the platform and Rust version.

```text
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

For research changes, run `python validation/audit15.py` to check the published holdout counts. Preserve the original release and locked study scripts when developing a new candidate.

Use [the replay instructions](validation/README.md) for changes to the external study. Keep the associated SHA-256 values and provenance for each input. Include performance measurements when changing graph traversal or matching. For sensitive issues see [SECURITY.md](SECURITY.md). Original code is licensed under [MIT](LICENSE).
