"""Build local release candidates from a reviewed checkout. Does not publish."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ("Cargo.toml", "Cargo.lock", "LICENSE", "README.md", "CHANGELOG.md",
           "CONTRIBUTING.md", "SECURITY.md", ".gitignore", ".gitattributes",
           ".github/sbomguard.svg", ".github/sbomguard-mobile.svg", ".github/workflows/*.yml", ".github/ISSUE_TEMPLATE/*.md", ".github/pull_request_template.md",
           "CITATION.cff", "paper/*.md", "paper/*.pdf", "paper/*.py", "paper/requirements.txt", "crates/*/Cargo.toml", "crates/*/src/*.rs",
           "Dockerfile", "Dockerfile.dockerignore", "crates/*/fixtures/*.json", "crates/*/LICENSE", "crates/*/README.md",
           "crates/*/src/*.html", "crates/*/tests/*.rs", "docs/*.md", "examples/README.md", "examples/*/*.json",
           "scripts/*.py", "scripts/*.ps1", "benchmarks/*.py", "benchmarks/*.md",
           "benchmarks/*.json", "benchmarks/requirements.txt", "validation/*.py", "validation/phase21_batch.rs",
           "validation/*.md", "validation/sources.json", "validation/results.json",
           "validation/phase06-study.json", "validation/phase06-comparison.json",
           "validation/phase07-study.json", "validation/phase07-comparison.json",
           "validation/phase07-identity.json", "validation/phase08-sources.json",
           "validation/phase08-results.json", "validation/phase08-audit.json",
           "validation/phase09-sources.json", "validation/phase09-results.json",
           "validation/phase10-controls.json", "validation/phase10-mergers.json",
           "validation/phase10-audit.json", "validation/phase11-cases.json",
           "validation/phase11-freeze.json", "validation/phase11-labels.json",
           "validation/phase11-lock.json", "validation/phase11-pool.json",
           "validation/phase11-results.json", "validation/phase11-sources.json",
           "validation/phase12-freeze.json", "validation/phase12-cases.json",
           "validation/phase12-results.json", "validation/phase12-guards.json",
           "validation/phase13-audit.json", "validation/phase13-candidate.json",
           "validation/phase13-cases.json", "validation/phase13-freeze.json",
           "validation/phase13-labels.json", "validation/phase13-lock.json",
           "validation/phase13-npm-lock.json", "validation/phase13-pool.json",
           "validation/phase13-regression.json", "validation/phase13-results.json",
           "validation/phase13-sources.json", "validation/phase14-candidate.json",
           "validation/phase14-cases.json", "validation/phase14-guards.json",
           "validation/phase14-namespace.json", "validation/phase14-results.json",
           "validation/phase15-plan.md", "validation/phase15-lock.json", "validation/phase15-labels.json",
           "validation/phase15-pool.json", "validation/phase15-freeze.json", "validation/phase15-sources.json",
           "validation/phase15-cases.json", "validation/phase15-results.json", "validation/phase15-performance.json",
           "validation/phase23-*.json", "validation/phase23-cases.csv", "validation/phase24_compare.rs",
           "validation/phase24-*.json", "validation/phase24-cases.csv",
           "validation/phase25-*.json", "validation/phase25-cases.csv",
           "validation/phase25/*.py", "validation/phase25/*.rs",
            "validation/requirements-phase09.txt", "validation/requirements.txt", "tests/fixtures/README.md", "tests/fixtures/**/*.json")


def cargo(*args):
    return subprocess.check_output(["cargo", *args], cwd=ROOT, text=True, encoding="utf8")


def notices(metadata):
    sections = ["Third-party crates in the locked dependency graph, including build dependencies."]
    for pkg in sorted(metadata["packages"], key=lambda p: (p["name"], p["version"])):
        if pkg["source"] is None:
            continue
        folder = Path(pkg["manifest_path"]).parent
        files = [p for p in (folder / "LICENSE-MIT", folder / "LICENSE-UNICODE", folder / "COPYING") if p.is_file()]
        if not files or "MIT" not in (pkg["license"] or ""):
            raise RuntimeError(f"Review notices for {pkg['name']}")
        sections.append(f"{pkg['name']} {pkg['version']} | {pkg['license']}\n{pkg['repository']}")
        sections.extend(p.read_text(encoding="utf8").strip() for p in files)
    return "\n\n".join(sections) + "\n"


def make_zip(dest, entries):
    with zipfile.ZipFile(dest, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in sorted(entries.items()):
            archive.writestr(name, data)
    with zipfile.ZipFile(dest) as archive:
        if archive.testzip():
            raise RuntimeError("Archive integrity check failed")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("output", type=Path, help="New directory, outside the source tree or under dist/")
    args = ap.parse_args()
    host = next(line.split()[1] for line in subprocess.check_output(
        ["rustc", "-vV"], text=True).splitlines() if line.startswith("host:"))
    if host != "x86_64-pc-windows-msvc":
        raise SystemExit("This binary package currently targets native Windows x64 MSVC only.")
    cargo("build", "--locked", "--release", "--workspace")
    metadata = json.loads(cargo("metadata", "--locked", "--format-version", "1"))
    version = next(p["version"] for p in metadata["packages"] if p["name"] in ("sbomguard", "sbomguard-cli"))
    exe = Path(metadata["target_directory"]) / "release/sbomguard.exe"
    if subprocess.check_output([exe, "--version"], text=True).strip() != "sbomguard " + version:
        raise RuntimeError("Executable version differs from the Cargo manifest")
    sysroot = Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip())
    rust = sysroot / "share/doc/rust"
    src = {"SBOMGuard/" + p.relative_to(ROOT).as_posix(): p.read_bytes()
           for pattern in SOURCES for p in ROOT.glob(pattern) if p.is_file() and not p.is_symlink()}
    binary = {name: src["SBOMGuard/" + name] for name in
              ("LICENSE", "README.md", "CHANGELOG.md", "SECURITY.md", "examples/README.md", "docs/README.md", "docs/phase-04.md", "docs/phase-06.md", "docs/phase-07.md", "docs/phase-08.md", "docs/phase-09.md", "docs/phase-10.md", "docs/phase-11.md", "docs/phase-12.md", "docs/phase-13.md", "docs/phase-14.md", "docs/sbomasm-namespace.md", "docs/phase-15.md", "docs/phase-21.md", "docs/phase-22.md", "docs/phase-23.md", "docs/phase-24.md", "docs/phase-25.md",
               ".github/sbomguard.svg", ".github/sbomguard-mobile.svg", "paper/SBOMGuard-1.0.0.pdf")}
    binary.update({name.removeprefix("SBOMGuard/"): data for name, data in src.items()
                   if name.startswith("SBOMGuard/examples/")})
    binary["sbomguard.exe"] = exe.read_bytes()
    binary["THIRD_PARTY_NOTICES.txt"] = notices(metadata)
    binary["rust/COPYRIGHT-library.html"] = (rust / "COPYRIGHT-library.html").read_bytes()
    for path in (rust / "licenses").glob("*.txt"):
        binary["rust/licenses/" + path.name] = path.read_bytes()
    binary["START-HERE.txt"] = (
        "Extract this archive, then open PowerShell in the extracted directory.\n"
        ".\\sbomguard.exe --version\n"
        ".\\sbomguard.exe verify examples/phase04/a.json examples/phase04/b.json examples/phase04/merged.json\n"
        "Expect Review with SG008 and SG009. Append --json or --html to change formats.\n"
        ".\\sbomguard.exe verify examples/phase10/a.json examples/phase10/b.json examples/phase10/merged.json --json\n"
        "Expect Review with two new paths through a shared file.\n"
        ".\\sbomguard.exe verify examples/phase13/a.json examples/phase13/b.json examples/phase13/merged.json --strict=graph --json\n"
        "Expect Review with exit 0 after an exact declaration check. Try changed.json for exit 1.\n"
        ".\\sbomguard.exe verify examples/phase13/a.json examples/phase13/b.json examples/phase14/wrapped.json --strict=assembly --json\n"
        "Expect Review with exit 0. Switch to --strict=graph for exit 1 because the wrapper omits leaf lists.\n"
        "The README and walkthrough also describe files available in the source archive.\n")
    args.output.mkdir(parents=True, exist_ok=False)
    prefix = "sbomguard-" + version
    source_zip = args.output / (prefix + "-source.zip")
    win_zip = args.output / (prefix + "-" + host + ".zip")
    make_zip(source_zip, src)
    make_zip(win_zip, binary)
    with tempfile.TemporaryDirectory() as tmp:
        with zipfile.ZipFile(win_zip) as z:
            z.extractall(tmp)
        demo = subprocess.check_output([Path(tmp) / "sbomguard.exe", "verify",
            "examples/phase04/a.json", "examples/phase04/b.json", "examples/phase04/merged.json",
            "--json"], cwd=tmp)
        if sorted(d["code"] for d in json.loads(demo)["findings"]) != ["SG008", "SG009"]:
            raise RuntimeError("Packaged demonstration failed")
        for name, expected in (("merged", 0), ("redirected", 1)):
            check = subprocess.run([Path(tmp) / "sbomguard.exe", "verify",
                "examples/phase22/a.json", "examples/phase22/b.json",
                f"examples/phase22/{name}.json", "--strict=graph", "--json"],
                cwd=tmp, stdout=subprocess.PIPE)
            if check.returncode != expected:
                raise RuntimeError(f"Unexpected graph decision for {name}.json")
    sums = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in (source_zip, win_zip))
    (args.output / "SHA256SUMS.txt").write_text(sums, encoding="ascii", newline="\n")
    print(sums)


if __name__ == "__main__":
    main()
