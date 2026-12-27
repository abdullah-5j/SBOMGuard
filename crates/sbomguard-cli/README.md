# SBOMGuard

Compare two source CycloneDX 1.6 JSON SBOMs with their merged output. See missing components, redirected links and changes in which packages each application can reach.

```sh
cargo install sbomguard --locked
sbomguard verify a.json b.json merged.json
sbomguard verify a.json b.json merged.json --json > report.json
```

The merged file goes last. A Review exits 0 by default. Add `--strict` to block a Review. Inconsistent results exit 1 and invalid inputs exit 2. Check coverage and skipped links before relying on a pass.

[Try the demo](https://writeups.abdullah5j.me/writeups/research/sbomguard/#try-the-merge) · [Examples and policies](https://github.com/abdullah-5j/SBOMGuard/tree/main/examples) · [GitHub Action](https://github.com/marketplace/actions/sbomguard)
