"""Paired replay. Both CLIs read the very same inputs before the next mutation."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from study import SOURCES, controls, inputs, invoke

EXPECTED = {"lost": "SG004", "redirect": "SG005", "dangling": "SG002"}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def version(path):
    return subprocess.check_output([path, "--version"], text=True).strip()


def evidence_matches(finding, case, row, index):
    """A generic error, review or added edge alone earns no credit."""
    if finding["code"] != EXPECTED[case]:
        return False
    prefix = f"/dependencies/{index}"
    target = prefix + "/dependsOn/0"
    if case == "dangling":
        return finding["details"] == {"id": "sbomguard-absent", "path": target}

    def matches(link, role, dest):
        return (link["document"] == role and link["relation"] == "dependsOn"
                and link["from"]["reference"] == prefix + "/ref"
                and link["from"]["bom_ref"] == row["ref"]
                and link["to"]["reference"] == target and link["to"]["bom_ref"] == dest)

    before = any(matches(link, "source_a", row["dependsOn"][0]) for link in finding["before"])
    if case == "lost":
        return before and not finding["after"]
    return before and any(matches(link, "merged", "sbomguard-leaf") for link in finding["after"])


def score(report, case, row, index):
    findings = report["findings"]
    result = {"verdict": report["verdict"], "codes": dict(sorted(Counter(f["code"] for f in findings).items()))}
    if case != "clean":
        result["exact"] = report["verdict"] == "Inconsistent" and any(
            evidence_matches(f, case, row, index) for f in findings)
    if report["report_version"] >= 3:
        result["selections"] = [{"status": m["status"], "role": m["sources"][0]["document"],
                                 "source": m["sources"][0]["pointer"], "merged": m["selected"]}
                                for m in report["mappings"] if m["selected"] is not None]
    if "coverage" in report:
        c = report["coverage"]
        if c["checked"] + len(report["skipped_links"]) != c["total"]:
            raise ValueError("Coverage accounting failed")
        result["coverage"] = {k: c[k] for k in ("status", "checked", "total")}
    return result


def compare(binaries, cache):
    rows = []
    for entry in inputs(cache, False):
        if entry.get("spec") != "1.6":
            continue
        source = cache / (entry["id"] + ".json")
        declarations = json.loads(source.read_bytes()).get("dependencies", [])
        chosen = next((i for i, r in enumerate(declarations) if r.get("dependsOn")), None)

        def both(_, a, b, merged):
            results = {"sha256": digest(merged)}
            for name, exe in binaries.items():
                code, report, error = invoke(exe, "verify", a, b, merged)
                if code == 2 or report["exit_code"] != code:
                    raise RuntimeError(error or "Exit code mismatch")
                results[name] = report
            if digest(merged) != results["sha256"]:
                raise ValueError("Verifier modified the input")
            return results

        with tempfile.TemporaryDirectory() as tmp:
            group = controls(None, source, Path(tmp), verify_case=both)
            for case, reports in group.items():
                item = {"input": entry["id"], "case": case, "expected": EXPECTED.get(case),
                        "merged_sha256": reports["sha256"]}
                for key in binaries:
                    item[key] = score(reports[key], case, declarations[chosen] if chosen is not None else None, chosen)
                rows.append(item)
    if Counter(r["case"] for r in rows) != {"clean": 14, "lost": 12, "redirect": 12, "dangling": 12}:
        raise ValueError("The Phase 05 case selection changed")
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("baseline", type=Path)
    ap.add_argument("candidate", type=Path)
    ap.add_argument("cache", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    binaries = {"baseline": args.baseline.resolve(), "candidate": args.candidate.resolve()}
    versions = {k: version(v) for k, v in binaries.items()}
    versions_pair = (versions["baseline"], versions["candidate"])
    releases = {("sbomguard 0.1.0-rc.1","sbomguard 0.1.0-rc.2"): "phase06-comparison.json",
                ("sbomguard 0.1.0-rc.2","sbomguard 0.1.0-rc.3"): "phase07-comparison.json"}
    if versions_pair not in releases:
        raise ValueError("Supply consecutive RC1/RC2 or RC2/RC3 builds, oldest first")
    rows = compare(binaries, args.cache)
    summary = {}
    for label in binaries:
        changed = [r for r in rows if r["case"] != "clean"]
        summary[label] = {
            "exact_by_case": {c: sum(r[label]["exact"] for r in changed if r["case"] == c) for c in EXPECTED},
            "exact": sum(r[label]["exact"] for r in changed),
            "any_hard_finding": sum(r[label]["verdict"] == "Inconsistent" for r in changed),
            "clean": dict(Counter(r[label]["verdict"] for r in rows if r["case"] == "clean")),
        }
        print(label, summary[label])
    result = {"versions": versions, "executables": {k: digest(v) for k, v in binaries.items()},
              "summary": summary, "trials": rows}
    if args.check:
        expected = json.loads(SOURCES.with_name(releases[versions_pair]).read_bytes())
        if expected["trials"] != rows:
            raise SystemExit("Case-level results differ from the reference study")
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf8")


if __name__ == "__main__":
    main()
