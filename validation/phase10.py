"""Compare RC3 and a candidate against the frozen, unmodified Phase 09 documents."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path

from phase09_audit import Inventory, audit, package
from phase09_run import HERE, require, sha, write
from study import invoke


def paths(r):
    return {(role, code, dest): hit for role, code, dest, hit in r.get("paths", [])}


def check_coordinates(report, docs, observed):
    # Validate the actual reference pointers, direction and package URLs. A
    # supplemental observation does not count as a build-level SG004/5/6.
    before = docs["source_a"].direct | docs["source_b"].direct
    after = docs["merged"].direct
    seen = set()
    for change in report.get("coordinate_changes", []):
        link = change["witness"]
        doc = docs[link["document"]]
        pair = doc.references[link["to"]["reference"]]
        require(pair == (link["from"]["bom_ref"], link["to"]["bom_ref"]), "Mislabeled direct witness")
        key = tuple(doc.labels[x] for x in pair)
        require(key == (package(change["from_purl"]), package(change["to_purl"])), "PURL mismatch")
        lost = change["change"] == "lost"
        require(change["change"] in ("lost", "added") and lost == (link["document"] != "merged"),
                "Direction mismatch")
        require(key in (before - after if lost else after - before) and key not in seen, "Wrong coordinate delta")
        seen.add(key)
    require(len(seen) <= observed.get("direct_lost", 0) + observed.get("direct_added", 0), "Outside audit")
    return len(seen)


def compare(entry, root, binaries, inputs, labels):
    path = root / "runs" / entry["file"]
    require(sha(path) == entry["sha256"], "Changed output " + entry["file"])
    names = [entry[k] for k in ("left", "right")]
    files = [root / "cache" / (n + ".json") for n in names] + [path]
    sources = [inputs[n] for n in names]
    out = Inventory(path)
    docs = dict(source_a=sources[0], source_b=sources[1], merged=out)
    audits, reports = [], []
    expected = {(role, code, labels[i]): hit for role, code, i, hit in entry["audit"].get("paths", [])}
    for exe in binaries:
        status, report, err = invoke(exe, "verify", *files)
        require(status in (0, 1) and report["exit_code"] == status, err or entry["file"])
        checked = audit(sources, out, report["findings"])
        require(paths(checked).keys() == expected.keys(), "Changed independent ground truth")
        require(checked["scope"] == entry["audit"]["scope"], "Changed graph scope")
        audits.append(checked)
        reports.append(report)
    old, new = reports
    require(sha(path) == entry["sha256"], "Output modified")
    require(paths(audits[0]) == expected and old["verdict"] == entry["verdict"]
            and Counter(f["code"] for f in old["findings"]) == entry["codes"], "RC3 mismatch")
    require(old["mappings"] == new["mappings"], "Component mappings changed")
    require(old["coverage"] == new["coverage"] and old["skipped_links"] == new["skipped_links"],
            "Build comparison coverage changed")
    require(old["verdict"] == new["verdict"], "Verdict changed")
    require([f for f in old["findings"] if not f["module"]] ==
            [f for f in new["findings"] if not f["module"]], "Non-path diagnostics changed")
    result = audits[1]
    actual = paths(result)
    require(all(actual[k] for k, hit in expected.items() if hit), "Lost a baseline hit")
    require(not result.get("unmatched_path_flags") and not result.get("out_of_scope_flags"),
            "Uncorroborated claim")
    require(sum(actual.values()) == sum(f["code"] in ("SG008", "SG009") for f in new["findings"]),
            "Duplicate path claim or claim on a broken graph")
    corroborated = 0
    for finding in new["findings"]:
        chain = finding.get("other_source_path", [])
        if not chain:
            continue
        require(finding["code"] == "SG008", "Unexpected peer path")
        role = "source_b" if finding["module"] == "source_a" else "source_a"
        src = docs[role]
        ref = src.root["bom-ref"]
        for hop in chain:
            require(hop["document"] == role and hop["from"]["bom_ref"] == ref and
                    src.references[hop["to"]["reference"]] == (ref, hop["to"]["bom_ref"]),
                    "Invalid other-source witness")
            ref = hop["to"]["bom_ref"]
        require(src.labels[ref] and src.labels[ref] == out.labels[finding["after"][-1]["to"]["bom_ref"]],
                "Other source reaches a different package")
        corroborated += 1
    roots = []
    for module in new["modules"]:
        check = module.get("provenance")
        if not check:
            continue
        require(result["scope"] == "both_roots" and module["skipped_reason"], "Unexpected fallback")
        role = module["document"]
        src = docs[role]
        other = sources[1 if role == "source_a" else 0]
        start, stop = out.locate(src.root), out.locate(other.root)
        require(start == check["merged_anchor"]["bom_ref"] and start != stop, "Incorrect root anchor")
        require(check["versioned_before"] == len(src.paths(src.root["bom-ref"], set()))
                and check["versioned_after"] == len(out.paths(start, {stop})), "PURL count mismatch")
        roots.append(role)
    return dict(file=entry["file"], sha256=entry["sha256"], verdict=new["verdict"], scope=result["scope"],
                other_source_paths=corroborated, fallback_roles=roots, before=sum(expected.values()), after=sum(actual.values()),
                expected=len(expected), gained=sum(k[1]=="SG008" and v for k, v in actual.items()),
                lost=sum(k[1]=="SG009" and v for k, v in actual.items()),
                missed=[[role,code,dest] for (role,code,dest),hit in actual.items() if not hit],
                path_examples=result.get("path_examples", []),
                coordinate_hits=check_coordinates(new, docs, result),
                direct_build_hits=result.get("direct_hits", 0), mappings=len(new["mappings"]))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for arg in ("rc3", "candidate", "evidence", "output"):
        ap.add_argument(arg, type=Path)
    ap.add_argument("--jobs", type=int, default=3)
    args = ap.parse_args()
    frozen = HERE / "phase09-results.json"
    data = json.loads(frozen.read_bytes())
    binaries = [args.rc3.resolve(), args.candidate.resolve()]
    require(sha(binaries[0]) == data["verifier"], "Expected original RC3")
    inputs = {}
    for name, digest in data["hashes"].items():
        f = args.evidence / "cache" / (name + ".json")
        require(sha(f) == digest, "Changed input " + name)
        inputs[name] = Inventory(f)
    require(len(data["results"]) == len({r["file"] for r in data["results"]}) == 308, "Missing output")
    def run(entry):
        return compare(entry, args.evidence, binaries, inputs, data["path_purls"])
    with ThreadPoolExecutor(args.jobs) as pool:
        rows = list(pool.map(run, data["results"]))
    totals = {k: sum(r[k] for r in rows) for k in ("before", "after", "expected", "gained", "lost",
              "coordinate_hits","direct_build_hits","mappings","other_source_paths")}
    totals.update(affected=sum(bool(r["expected"]) for r in rows), before_any=sum(bool(r["before"]) for r in rows),
                  after_any=sum(bool(r["after"]) for r in rows), withheld=sum(r["scope"]!="both_roots" for r in rows),
                  fallback_modules=sum(len(r["fallback_roles"]) for r in rows))
    print(totals)
    write(args.output, dict(phase09_sha256=sha(frozen), rc3=sha(binaries[0]), candidate=sha(binaries[1]),
                            totals=totals, results=rows))


if __name__ == "__main__":
    main()
