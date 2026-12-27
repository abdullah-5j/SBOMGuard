# sbomguard-core

Rust library for comparing two source CycloneDX 1.6 JSON documents with their merged output. Each argument is JSON text. A successful call can return findings. Inspect the verdict and link coverage before accepting a merge.

```rust
fn check(a: &str, b: &str, merged: &str) -> Result<(), String> {
    let report = sbomguard_core::reconcile(a, b, merged)?;
    for finding in &report.findings {
        println!("{} {}", finding.code, finding.reason);
    }
    Ok(())
}
```

[Documentation](https://docs.rs/sbomguard-core) · [CLI](https://github.com/abdullah-5j/SBOMGuard) · [Examples](https://github.com/abdullah-5j/SBOMGuard/tree/main/examples)
