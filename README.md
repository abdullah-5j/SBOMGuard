<p align="center">
  <picture>
    <source media="(max-width: 640px)" srcset=".github/sbomguard-mobile.svg">
    <img src=".github/sbomguard.svg" alt="SBOMGuard. After a merge, checkout loses its path to receipt and catalog gains it." width="1120">
  </picture>
</p>

[![Rust checks](https://github.com/abdullah-5j/SBOMGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/abdullah-5j/SBOMGuard/actions/workflows/ci.yml)
[![Research checks](https://github.com/abdullah-5j/SBOMGuard/actions/workflows/study.yml/badge.svg)](https://github.com/abdullah-5j/SBOMGuard/actions/workflows/study.yml)
[![GitHub Action](https://github.com/abdullah-5j/sbomguard-action/actions/workflows/test.yml/badge.svg)](https://github.com/abdullah-5j/sbomguard-action/actions/workflows/test.yml)

**Did your SBOM merge keep the right dependencies?** SBOMGuard compares two software bills of materials (SBOMs) with their merged output. It shows which packages disappeared, which links changed and which applications gained or lost a path to a package.

[**Try the interactive demo**](https://writeups.abdullah5j.me/writeups/research/sbomguard/#try-the-merge) · [Download the CLI](#try-it) · [GitHub Marketplace](https://github.com/marketplace/actions/sbomguard) · [Research paper](paper/SBOMGuard-1.0.0.pdf)

## What a package count misses

In the [example shipped with the CLI](examples/phase04/), all five components survive. A dependency moves between two copies of `transport`. Follow the path to `receipt`.

```text
Before the merge                   After the merge
checkout → transport → receipt     checkout → transport
catalog  → transport               catalog  → transport → receipt
```

SBOMGuard reports both changes and points to the exact JSON entries. [Trace the links](examples/README.md#trace-a-dependency) or [read the full terminal output](https://writeups.abdullah5j.me/assets/research/sbomguard/paths/default.txt).

```text
Review | 2 finding(s)
SG008  catalog@1 now reaches receipt@1
SG009  checkout@1 no longer reaches receipt@1
```

## Try it

**No installation needed for the [browser demo](https://writeups.abdullah5j.me/writeups/research/sbomguard/#try-the-merge).** It replays saved CLI runs. To check your own files locally, download a v1.0.0 archive below. Each includes the executable and example files. You can also [run it in GitHub Actions](#use-in-ci) without installing Rust.

| Platform | Download | SHA-256 |
| --- | --- | --- |
| Windows | [x64 ZIP](https://github.com/abdullah-5j/SBOMGuard/releases/download/v1.0.0/sbomguard-1.0.0-x86_64-pc-windows-msvc.zip) | [Checksums](https://github.com/abdullah-5j/SBOMGuard/releases/download/v1.0.0/SHA256SUMS.txt) |
| Linux | [x86_64](https://github.com/abdullah-5j/SBOMGuard/releases/download/v1.0.0/sbomguard-1.0.0-x86_64-unknown-linux-gnu.tar.gz) · [ARM64](https://github.com/abdullah-5j/SBOMGuard/releases/download/v1.0.0/sbomguard-1.0.0-aarch64-unknown-linux-gnu.tar.gz) | [Checksums](https://github.com/abdullah-5j/SBOMGuard/releases/download/v1.0.0/SHA256SUMS-unix.txt) |
| macOS | [Apple Silicon](https://github.com/abdullah-5j/SBOMGuard/releases/download/v1.0.0/sbomguard-1.0.0-aarch64-apple-darwin.tar.gz) · [Intel](https://github.com/abdullah-5j/SBOMGuard/releases/download/v1.0.0/sbomguard-1.0.0-x86_64-apple-darwin.tar.gz) | [Checksums](https://github.com/abdullah-5j/SBOMGuard/releases/download/v1.0.0/SHA256SUMS-unix.txt) |

[Verify the download](https://github.com/abdullah-5j/SBOMGuard/releases/tag/v1.0.0), extract it and open a terminal in the folder containing the executable. Linux requires glibc 2.34 or newer. The Windows binary is unsigned. The macOS binaries are ad hoc signed and unnotarized.

**Linux or macOS**

```sh
./sbomguard verify examples/phase04/a.json examples/phase04/b.json examples/phase04/merged.json
```

**Windows PowerShell**

```powershell
.\sbomguard.exe verify examples/phase04/a.json examples/phase04/b.json examples/phase04/merged.json
```

Expect the two findings above. **Review exits 0 by default.** Add `--strict` to block the same merge with exit code 1.

**Docker (Linux x86_64 and ARM64)**

```sh
docker pull ghcr.io/abdullah-5j/sbomguard:1.0.0
docker run --rm ghcr.io/abdullah-5j/sbomguard:1.0.0 --version
```

Open Bash or PowerShell in the directory containing your three JSON files. This mounts the directory read-only and disables networking during verification. The container runs as UID 65532 and needs read access to the files.

```sh
docker run --rm --network none --read-only --mount "type=bind,source=${PWD},target=/data,readonly" ghcr.io/abdullah-5j/sbomguard:1.0.0 verify a.json b.json merged.json
```

<details>
<summary>Build from source with stable Rust and Git</summary>

```sh
git clone --branch v1.0.0 https://github.com/abdullah-5j/SBOMGuard.git
cd SBOMGuard
cargo install --locked --path crates/sbomguard-cli
sbomguard verify examples/phase04/a.json examples/phase04/b.json examples/phase04/merged.json
```

[Install Rust](https://rustup.rs/) · [Source ZIP](https://github.com/abdullah-5j/SBOMGuard/releases/download/v1.0.0/sbomguard-1.0.0-source.zip) · [Rust library](crates/sbomguard-core/src/lib.rs)

</details>

## Check your own merge

Use **two CycloneDX 1.6 JSON sources and one merged file**, in that order. From the extracted folder on Windows, replace `./sbomguard` with `.\sbomguard.exe`.

```sh
./sbomguard inspect a.json
./sbomguard verify a.json b.json merged.json
./sbomguard verify a.json b.json merged.json --html > report.html
./sbomguard verify a.json b.json merged.json --json > report.json
```

Each source needs a nonempty inventory and resolvable references. If both declare application roots, the roots must be distinct. SBOMGuard checks declared relationships. It cannot prove which packages were installed or whether the source inventories were complete.

## Use in CI

Add this step after generating the three files in your workspace. [Copy a complete workflow](https://github.com/abdullah-5j/sbomguard-action#check-a-merge) · [View our running example](.github/workflows/action-example.yml) · [Action inputs and outputs](https://github.com/abdullah-5j/sbomguard-action#read-the-results)

```yaml
- uses: abdullah-5j/sbomguard-action@v1.0.0
  with:
    source-a: sboms/checkout.cdx.json
    source-b: sboms/catalog.cdx.json
    merged: sboms/merged.cdx.json
    policy: default
```

| Exit | What happened |
| --- | --- |
| `0` | Pass, or a Review allowed by the selected policy |
| `1` | Inconsistent, or a Review blocked by policy |
| `2` | Invalid input or command |

Start with the default policy and inspect `coverage` and `skipped_links` in the [JSON report](https://writeups.abdullah5j.me/assets/research/sbomguard/paths/default.json). Compare [strict, graph and assembly policies](examples/README.md#using-sbomguard-in-ci) on your own merges before enforcing one.

## Research and limits

We froze the verifier and evaluated **2,280 cases from 100 projects** across Go, Rust, Python and npm. It detected all 7,254 labeled reachability changes in controlled mutations and all 26 in merger outputs, with no extra path events in this sample.

Policy decisions are a separate question. Of the 700 merger outputs without labeled path changes, graph mode blocked 698 and assembly mode blocked 302. A Review can reflect unresolved identity or missing evidence. The author ran the evaluation and it has yet to be independently replicated.

[Study and limitations](docs/phase-25.md) · [Case ledger](validation/phase25-cases.csv) · [Reproduce the counts](validation/phase25-replay.md) · [Verox writeup](https://writeups.abdullah5j.me/writeups/research/sbomguard/)

[More examples](examples/README.md) · [Contributing](CONTRIBUTING.md) · [Report a problem](SECURITY.md) · [MIT license](LICENSE)
