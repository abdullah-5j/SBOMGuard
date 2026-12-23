"""Collect fresh, inventory-only inputs or verify the frozen local corpus."""
import argparse
import json
from pathlib import Path
import subprocess
from urllib.request import urlopen

from phase09_run import PLAN, require, sha, write, HERE


def retrieve(url, dest, digest):
    if not dest.exists():
        import hashlib
        with urlopen(url, timeout=90) as response:
            raw = response.read(16 * 1024 * 1024)
        require(hashlib.sha256(raw).hexdigest() == digest, "Unexpected download for " + dest.name)
        dest.write_bytes(raw)
    require(sha(dest) == digest, "Digest mismatch for " + dest.name)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("workspace", type=Path)
    ap.add_argument("--trivy", type=Path, help="Trivy 0.70.0 for new inventories")
    ap.add_argument("--check", action="store_true", help="Verify an existing frozen cache without networking")
    args = ap.parse_args()
    root = args.workspace.resolve()
    cache = root / "cache"
    if args.check:
        for r in PLAN["inputs"]:
            require(sha(cache / (r["id"] + ".json")) == r["hash"], "Unexpected " + r["id"])
        print("Verified all 23 original documents")
        return
    require(args.trivy is not None, "Supply --trivy or --check")
    trivy = args.trivy.resolve()
    require("Version: 0.70.0" in subprocess.check_output([trivy, "--version"], text=True), "Trivy version")
    cache.mkdir(exist_ok=True, parents=True)
    for r in json.loads((HERE / "sources.json").read_bytes()):
        if r["id"].endswith(".schema"):
            retrieve(r["url"], root / (r["id"] + ".json"), r["sha256"])
    records = []
    for entry in PLAN["inputs"]:
        name = entry["id"]
        dest = cache / (name + ".json")
        require(not dest.exists() or entry["origin"] == "published" or
                sha(dest) == entry["hash"], "Use a fresh workspace to regenerate Trivy inputs")
        files = entry["files"]
        if entry["origin"] == "published":
            retrieve(files[0]["url"], dest, entry["hash"])
        else:
            if entry["origin"] == "image":
                flags = ["image", "--image-src", "remote", "--platform", "linux/amd64"]
                source = "docker.io/library/" + entry["source"]
            else:
                flags = ["fs"]
                path = root / "src" / name
                path.mkdir(exist_ok=True, parents=True)
                for item in files:
                    retrieve(item["url"], path / item["file"], item["sha256"])
                require({p.name for p in path.iterdir()} == {f["file"] for f in files}, "Unexpected project files")
                source = str(path.relative_to(root))
            if not dest.exists():
                subprocess.run([trivy, *flags, "--format", "cyclonedx", "--skip-db-update",
                                "--skip-java-db-update", "--disable-telemetry", "--skip-version-check",
                                "--offline-scan", "--no-progress", "--cache-dir", "./trivy-cache",
                                "--output", str(dest), source], check=True, cwd=root, timeout=240)
            doc = json.loads(dest.read_bytes())
            require(doc["specVersion"] == "1.6", "Unexpected schema version")
            if entry["origin"] == "image":
                props = doc["metadata"]["component"]["properties"]
                require(all(k in props for k in files), "Image digest changed for " + source)
        records.append(dict(id=name, sha256=sha(dest)))
    write(root / "generated.json", records)


if __name__ == "__main__":
    main()
