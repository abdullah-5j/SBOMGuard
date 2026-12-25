<p align="center">
  <picture>
    <source media="(max-width: 640px)" srcset=".github/sbomguard-mobile.svg">
    <img src=".github/sbomguard.svg" alt="SBOMGuard. After a merge, checkout loses its path to receipt and catalog gains it." width="1120">
  </picture>
</p>

**SBOMGuard checks whether a merge changed which application depends on a package.** Give it two source SBOMs and the merged file. The CLI reads **CycloneDX 1.6 JSON** locally and traces missing packages, redirected links and changed paths to the exact JSON entries.

[Download v1.0.0](https://github.com/abdullah-5j/SBOMGuard/releases/tag/v1.0.0) · [Verify a merge](#check-your-own-merge) · [CI](examples/README.md#using-sbomguard-in-ci) · [Paper (PDF)](paper/SBOMGuard-1.0.0.pdf)

## Try it

**Linux and macOS** — Choose your CPU, then follow the [verification and demo instructions](https://github.com/abdullah-5j/SBOMGuard/releases/tag/v1.0.0) with [SHA256SUMS-unix.txt](https://github.com/abdullah-5j/SBOMGuard/releases/download/v1.0.0/SHA256SUMS-unix.txt). Linux requires glibc 2.34 or newer. The macOS builds are ad hoc signed and unnotarized.

[Linux x86_64](https://github.com/abdullah-5j/SBOMGuard/releases/download/v1.0.0/sbomguard-1.0.0-x86_64-unknown-linux-gnu.tar.gz) · [Linux ARM64](https://github.com/abdullah-5j/SBOMGuard/releases/download/v1.0.0/sbomguard-1.0.0-aarch64-unknown-linux-gnu.tar.gz) · [macOS Intel](https://github.com/abdullah-5j/SBOMGuard/releases/download/v1.0.0/sbomguard-1.0.0-x86_64-apple-darwin.tar.gz) · [macOS Apple Silicon](https://github.com/abdullah-5j/SBOMGuard/releases/download/v1.0.0/sbomguard-1.0.0-aarch64-apple-darwin.tar.gz)

**Windows x64** — [Download the CLI and examples](https://github.com/abdullah-5j/SBOMGuard/releases/download/v1.0.0/sbomguard-1.0.0-x86_64-pc-windows-msvc.zip), extract the ZIP and open PowerShell in that folder. The executable is unsigned. [Check the SHA-256 sums](https://github.com/abdullah-5j/SBOMGuard/releases/download/v1.0.0/SHA256SUMS.txt).

```powershell
.\sbomguard.exe verify examples/phase04/a.json examples/phase04/b.json examples/phase04/merged.json
```

**From source** — With [stable Rust](https://rustup.rs/) and Git installed, run the same example.

```sh
git clone https://github.com/abdullah-5j/SBOMGuard.git
cd SBOMGuard
cargo install --locked --path crates/sbomguard-cli
sbomguard verify examples/phase04/a.json examples/phase04/b.json examples/phase04/merged.json
```

The [merged file](examples/phase04/merged.json) still lists every package. One link moved between two copies of `transport`. These lines from the report show why that matters.

```text
Review | 2 finding(s)
SG008  catalog@1 now reaches receipt@1
SG009  checkout@1 no longer reaches receipt@1
```

**Review exits 0 by default.** Run the example again with `--strict` to see the same findings with exit code 1. [Follow both paths through the JSON](examples/README.md#trace-a-dependency).

## Check your own merge

Put the merged file **last**. From an extracted archive, use `./sbomguard` on Linux or macOS and `.\sbomguard.exe` on Windows in place of `sbomguard`.

```sh
sbomguard inspect a.json
sbomguard verify a.json b.json merged.json
sbomguard verify a.json b.json merged.json --html > report.html
sbomguard verify a.json b.json merged.json --json > report.json
```

Each source needs a nonempty inventory and resolvable references. If both declare application roots, the roots must be distinct. SBOMGuard checks declared relationships. It cannot establish what was installed or whether the sources were complete.

## Use in CI

On GitHub, use [SBOMGuard for GitHub Actions](https://github.com/abdullah-5j/sbomguard-action) after your merge step. The [example workflow](.github/workflows/action-example.yml) checks the two dependency changes above and reads the JSON report.

- **0** — Pass or a Review allowed by your policy.
- **1** — Inconsistent or a Review blocked by your policy.
- **2** — Invalid input or command.

Start with the JSON report. Check `coverage` and `skipped_links` before relying on a pass. Use `--strict` to block every Review, or [compare graph and assembly policies](examples/README.md#using-sbomguard-in-ci) before enforcing one in CI.

## Learn more

[Worked examples](examples/README.md) · [Rust library](crates/sbomguard-core/src/lib.rs) · [Evaluation on 100 projects](docs/phase-25.md) · [Report a problem](SECURITY.md) · [Contribute](CONTRIBUTING.md) · [MIT license](LICENSE)
