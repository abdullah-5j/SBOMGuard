"""Package on the target host and cross-check the four archives before publication."""
import argparse
import gzip
import hashlib
import io
import json
import platform
import re
import subprocess
import tarfile
import tempfile
from pathlib import Path

from package import notices

# ELF e_machine or Mach-O cputype. Reject the wrong architecture even if
# translation on the runner would allow its smoke tests to succeed.
TARGETS = {
    "x86_64-unknown-linux-gnu": ("Linux", "x86_64", 62),
    "aarch64-unknown-linux-gnu": ("Linux", "aarch64", 183),
    "x86_64-apple-darwin": ("Darwin", "x86_64", 0x01000007),
    "aarch64-apple-darwin": ("Darwin", "arm64", 0x0100000C),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def output(*args):
    return subprocess.check_output(args, text=True, encoding="utf8").strip()


def stem(tag, target):
    require(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag), "Invalid tag")
    require(target in TARGETS, "Unknown target")
    return f"sbomguard-{tag[1:]}-{target}"


def checksum(path):
    return f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"


def check_header(header, target):
    system, _, machine = TARGETS[target]
    if system == "Linux":
        require(header[:6] == b"\x7fELF\x02\x01", "Expected 64-bit little-endian ELF")
        actual = int.from_bytes(header[18:20], "little")
    else:
        require(header[:4] == b"\xcf\xfa\xed\xfe", "Expected 64-bit little-endian Mach-O")
        actual = int.from_bytes(header[4:8], "little")
    require(actual == machine, f"Wrong architecture for {target}")


def inspect_archive(folder, tag, target):
    base = stem(tag, target)
    path = folder / (base + ".tar.gz")
    line = checksum(path)
    require(Path(str(path) + ".sha256").read_bytes() == line.encode(), f"Bad checksum for {path}")
    with tarfile.open(path, "r:gz") as archive:
        entries = archive.getmembers()
        require(len(entries) == len({e.name for e in entries}), "Duplicate path")
        for e in entries:
            require(e.isfile() and e.name.startswith(base + "/") and
                    ".." not in e.name.split("/") and "\\" not in e.name, "Unexpected entry")
        exe = archive.getmember(base + "/sbomguard")
        require(exe.mode == 0o755, "Missing executable permissions")
        check_header(archive.extractfile(exe).read(32), target)
        for name in ["LICENSE", "THIRD_PARTY_NOTICES.txt", "rust/COPYRIGHT-library.html"]:
            require(archive.getmember(base + "/" + name).size > 0, name)
        meta = json.load(archive.extractfile(base + "/build.json"))
        require(meta["tag"] == tag and meta["target"] == target, "Incorrect metadata")
        require(re.fullmatch("[0-9a-f]{40}", meta["commit"]), "Invalid commit")
    print(line, end="")
    return line, meta


def smoke(folder, tag):
    def run(code, *args):
        proc = subprocess.run([folder / "sbomguard", *args], cwd=folder, capture_output=True,
                              encoding="utf8", timeout=30)
        require(proc.returncode == code, f"{args} returned {proc.returncode}: {proc.stderr}")
        return proc.stdout

    require(run(0, "--version").strip() == "sbomguard " + tag[1:], "Unexpected version")
    demo = ["verify", "examples/phase04/a.json", "examples/phase04/b.json",
            "examples/phase04/merged.json"]
    run(0, "inspect", demo[1])
    require("<html" in run(0, *demo, "--html"), "HTML report missing")
    for code, opts in [(0, []), (1, ["--strict"])]:
        report = json.loads(run(code, *demo, "--json", *opts))
        require(report["verdict"] == "Review" and report["exit_code"] == code and
                sorted(f["code"] for f in report["findings"]) == ["SG008", "SG009"],
                "Unexpected path findings")
    for name, code in [("merged", 0), ("redirected", 1)]:
        run(code, "verify", "examples/phase22/a.json", "examples/phase22/b.json",
            f"examples/phase22/{name}.json", "--strict=graph", "--json")
    run(2, "verify")
    print("Extracted executable passed version, inspect, HTML, path findings and exit codes 0/1/2")


def package(folder, tag, target):
    base = stem(tag, target)
    system, cpu, _ = TARGETS[target]
    require((platform.system(), platform.machine()) == (system, cpu), "Native runner required")
    rust = output("rustc", "-vV")
    require("host: " + target in rust.splitlines(), "Rust host mismatch")
    metadata = json.loads(output("cargo", "metadata", "--locked", "--format-version", "1"))
    version = next(p["version"] for p in metadata["packages"] if p["name"] in ("sbomguard", "sbomguard-cli"))
    require(tag == "v" + version, "Cargo version does not match release tag")
    commit = output("git", "rev-parse", "HEAD")
    require(output("git", "rev-parse", f"refs/tags/{tag}^{{commit}}") == commit, "Wrong tag")
    require(not output("git", "status", "--porcelain", "--untracked-files=no"), "Dirty source")
    meta = dict(tag=tag, target=target, commit=commit, rust=rust.splitlines()[0],
                lock_sha256=hashlib.sha256(Path("Cargo.lock").read_bytes()).hexdigest())
    print(json.dumps(meta))
    exe = Path(metadata["target_directory"]) / "release/sbomguard"
    check_header(exe.read_bytes()[:32], target)
    if system == "Darwin":
        subprocess.run(["codesign", "--sign", "-", "--force", str(exe)], check=True)
        subprocess.run(["codesign", "--verify", "--strict", str(exe)], check=True)
    else:
        versions = re.findall(rb"GLIBC_(\d+)\.(\d+)\x00", exe.read_bytes())
        require(versions, "Cannot identify glibc requirement")
        meta["glibc"] = ".".join(map(str, max((int(a), int(b)) for a, b in versions)))
        print("Highest referenced glibc version", meta["glibc"])
    files = {p.as_posix(): p.read_bytes() for p in Path("examples").glob("*/*.json")
             if p.is_file() and not p.is_symlink()}
    files["sbomguard"] = exe.read_bytes()
    files["LICENSE"] = Path("LICENSE").read_bytes()
    files["THIRD_PARTY_NOTICES.txt"] = notices(metadata).encode()
    docs = Path(output("rustc", "--print", "sysroot")) / "share/doc/rust"
    for p in [docs / "COPYRIGHT-library.html", *docs.glob("licenses/*.txt")]:
        files["rust/" + p.relative_to(docs).as_posix()] = p.read_bytes()
    files["build.json"] = (json.dumps(meta, indent=2) + "\n").encode()
    files["README.txt"] = (
        f"SBOMGuard {version} for {target}\n\n"
        "./sbomguard --version\n"
        "./sbomguard verify examples/phase04/a.json examples/phase04/b.json examples/phase04/merged.json\n\n"
        "Expect Review with SG008 and SG009. Review exits 0 by default and 1 with --strict.\n"
        "Put the merged CycloneDX 1.6 JSON file last. Append --json or --html for a report.\n"
        f"https://github.com/abdullah-5j/SBOMGuard/releases/tag/{tag}\n"
    ).encode()
    folder.mkdir(parents=True, exist_ok=True)
    archive = folder / (base + ".tar.gz")
    with archive.open("xb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w") as tar:
            for name, data in sorted(files.items()):
                entry = tarfile.TarInfo(base + "/" + name)
                entry.mode = 0o755 if name == "sbomguard" else 0o644
                entry.size = len(data)
                tar.addfile(entry, io.BytesIO(data))
    Path(str(archive) + ".sha256").write_bytes(checksum(archive).encode())
    inspect_archive(folder, tag, target)
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["tar", "-xzf", str(archive.resolve()), "-C", tmp], check=True)
        smoke(Path(tmp) / base, tag)


def verify(folder, tag):
    expected = {stem(tag, t) + ".tar.gz" for t in TARGETS}
    require({p.name for p in folder.glob("*.tar.gz")} == expected, "Missing or extra archives")
    records = [inspect_archive(folder, tag, t) for t in TARGETS]
    for key in ("commit", "lock_sha256", "rust"):
        require(len({meta[key] for _, meta in records}) == 1, f"Inconsistent {key}")
    print("Verified revision", records[0][1]["commit"])
    (folder / "SHA256SUMS-unix.txt").write_bytes("".join(line for line, _ in records).encode())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(required=True, dest="command")
    for mode in ("package", "verify"):
        sub = modes.add_parser(mode)
        sub.add_argument("tag")
        if mode == "package":
            sub.add_argument("target", choices=TARGETS)
        sub.add_argument("folder", type=Path)
    args = parser.parse_args()
    if args.command == "package":
        package(args.folder, args.tag, args.target)
    else:
        verify(args.folder, args.tag)
