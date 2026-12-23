"""Paired blind replay of the frozen Phase 08 manifest. Run with --help for usage."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile

from phase08_cases import MANIFEST, corpus, dump, generate, require, sha
from study import invoke

EXPECTED = {"delete": "SG004", "redirect": "SG005", "twin": "SG005", "dangling": "SG002"}


def evidence(f, edit, truth):
    case = edit["case"]
    if f["code"] != EXPECTED[case]:
        return False
    prefix = edit["declaration"]
    ref = f"{prefix}/dependsOn/{edit['index']}"
    if case == "dangling":
        return f["details"] == {"id": edit["new_to"], "path": ref}

    def matches(link, role, source, dest, srcptr, dstptr):
        return (link["document"] == role and link["relation"] == "dependsOn"
                and link["from"]["reference"] == prefix + "/ref"
                and link["from"]["definition"] == srcptr and link["from"]["bom_ref"] == source
                and link["to"]["reference"] == ref
                and link["to"]["definition"] == dstptr and link["to"]["bom_ref"] == dest)

    before = any(matches(x, "source_a", edit["old_from"], edit["old_to"],
                         edit["from_pointer"], edit["to_pointer"]) for x in f["before"])
    if case == "delete":
        return before and not f["after"]
    return before and any(matches(x, "merged", edit["new_from"], edit["new_to"],
                                  truth["source_a", edit["from_pointer"]][0], edit["new_pointer"])
                          for x in f["after"])


def score(exe, paths, truth, target, edit):
    case = edit["case"]
    code, report, error = invoke(exe, "verify", *paths)
    if code == 2:
        return dict(verdict="InputError", error=error, exact=False, assignments={}, wrong=[],
                    focus="error", codes={}, coverage="none", other_hard=0)
    require(report["exit_code"] == code and report["report_version"] in (2, 3, 4), "Report version or exit mismatch")
    statuses = Counter()
    wrong, seen, used = [], set(), set()
    focus = None
    for m in report["mappings"]:
        sources = [(s["document"], s["pointer"]) for s in m["sources"]]
        require(not seen.intersection(sources), "Repeated source")
        seen.update(sources)
        status = m["status"]
        if ("source_a", target) in sources:
            focus = status
        if status in ("shared", "ambiguous", "blocked", "missing"):
            continue
        require(status in ("exact", "contextual") and len(sources) == 1, "Unexpected assignment status")
        key, = sources
        if status == "exact":
            node, = m["candidates"]
        else:
            node, = [c for c in m["candidates"] if c["pointer"] == m["selected"]]
        actual = node["pointer"], node["bom_ref"]
        if actual != truth[key] or actual[0] in used:
            wrong.append(dict(source=key, expected=truth[key], observed=actual, status=status))
        used.add(actual[0])
        statuses[status] += 1
    require(seen == set(truth) and focus is not None, "Incomplete mapping inventory")
    findings = report["findings"]
    hits = [f for f in findings if case in EXPECTED and evidence(f, edit, truth)]
    extra = [f for f in findings if f not in hits and f["code"] not in ("SG007", "SG008", "SG009")]
    c = report["coverage"]
    require(c["checked"] + len(report["skipped_links"]) == c["total"], "Coverage accounting")
    return dict(verdict=report["verdict"], codes=dict(Counter(f["code"] for f in findings)),
                exact=bool(hits) and report["verdict"] == "Inconsistent", other_hard=len(extra),
                coverage=c["status"], focus=focus, assignments=dict(statuses), wrong=wrong)


def project(entry, cache, binaries):
    path = cache / (entry["sha256"] + ".json")
    trials = []
    with tempfile.TemporaryDirectory() as temp:
        weak, bpath, merged = [Path(temp) / (x + ".json") for x in ("weak", "b", "merged")]
        for a, b, out, truth, target, edit in generate(json.loads(path.read_bytes()), entry):
            apath = weak if edit["case"].startswith("weak") else path
            if apath == weak:
                weak.write_bytes(dump(a))
            bpath.write_bytes(dump(b))
            merged.write_bytes(dump(out))
            paths = (apath, bpath, merged)
            hashes = [sha(p.read_bytes()) for p in paths]
            trial = dict(edit=edit, merged_sha256=hashes[2])
            for label, exe in binaries.items():
                trial[label] = score(exe, paths, truth, target, edit)
                require(hashes == [sha(p.read_bytes()) for p in paths], "Modified input")
            trials.append(trial)
        require(len({t["merged_sha256"] for t in trials[:11]}) == 11, "Repeated mutation")
        return dict(id=entry["id"], repo=entry["repo"], focus_pointer=target, nodes=len(truth),
                    companion_sha256=sha(bpath.read_bytes()), weak_sha256=sha(weak.read_bytes()), trials=trials)


def summarize(projects, label):
    trials = [t for p in projects for t in p["trials"]]
    cases = Counter(t["edit"]["case"] for t in trials)
    require(cases == dict(delete=300, redirect=300, dangling=300, twin=100,
                          clean=100, weak_clean=100, weak_twin=100), "Incomplete experiment")
    changed = [t[label] for t in trials if t["edit"]["case"] in EXPECTED]
    main = [t[label] for t in trials if not t["edit"]["case"].startswith("weak")]
    weak = [t[label] for t in trials if t["edit"]["case"].startswith("weak")]
    controls = [t[label] for t in trials if t["edit"]["case"] == "clean"]
    return dict(by_case={case: sum(t[label]["exact"] for t in trials if t["edit"]["case"] == case)
                         for case in EXPECTED},
                exact=sum(t["exact"] for t in changed),
                all_ten=sum(sum(t[label]["exact"] for t in p["trials"]) == 10 for p in projects),
                hard=sum(t["verdict"] == "Inconsistent" for t in changed),
                clean=dict(Counter(t["verdict"] for t in controls)),
                input_errors=sum(t[label]["verdict"] == "InputError" for t in trials),
                extra_hard=sum(t["other_hard"] for t in changed),
                assignments=dict(sum((Counter(t["assignments"]) for t in main), Counter())),
                wrong=sum(len(t["wrong"]) for t in main),
                clean_focus=dict(Counter(t["focus"] for t in controls)),
                clean_coverage=dict(Counter(t["coverage"] for t in controls)),
                weak_focus=dict(Counter(t["focus"] for t in weak)),
                weak_wrong=sum(len(t["wrong"]) for t in weak))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ("baseline", "candidate", "cache", "output"):
        p.add_argument(arg, type=Path)
    p.add_argument("--download", action="store_true")
    p.add_argument("--check", action="store_true", help="Compare every trial with the reference ledger")
    p.add_argument("--jobs", type=int, default=3)
    args = p.parse_args()
    binaries = {k: getattr(args, k).resolve() for k in ("baseline", "candidate")}
    digests = {k: sha(v.read_bytes()) for k, v in binaries.items()}
    records = corpus(args.cache, args.download)
    projects = []
    with ThreadPoolExecutor(args.jobs) as pool:
        for item in pool.map(lambda r: project(r, args.cache, binaries), records):
            projects.append(item)
            if len(projects) % 10 == 0:
                print(len(projects), "of 100 projects complete", flush=True)
    summary = {k: summarize(projects, k) for k in binaries}
    result = dict(manifest_sha256=sha(MANIFEST.read_bytes()), executables=digests,
                  summary=summary, projects=projects)
    args.output.write_bytes((json.dumps(result, ensure_ascii=False, separators=(",", ":")) + "\n").encode())
    print(json.dumps(summary, indent=2))
    if args.check:
        expected = json.loads(MANIFEST.with_name("phase08-results.json").read_bytes())
        require(expected["projects"] == projects and expected["summary"] == summary, "Replay differs")


if __name__ == "__main__":
    main()
