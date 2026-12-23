"""Audit generated graph deltas and run separate clean, two-real-input controls."""
import argparse
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import tempfile

from phase08_cases import MANIFEST, ROOT, corpus, dump, generate, require, sha
from phase08 import EXPECTED, score, summarize
from study import schema_checker


def inventory(doc):
    records = {f"/components/{i}": n for i, n in enumerate(doc["components"])}
    if doc.get("metadata", {}).get("component"):
        records[ROOT] = doc["metadata"]["component"]
    return records


def edges(doc):
    return Counter((row["ref"], ref) for row in doc.get("dependencies", []) for ref in row.get("dependsOn", []))


def check_base(a, b, out, truth, focus=None):
    # Build the expected graph from the two separate input edge multisets.
    actual = inventory(out)
    require(len(actual) == len(truth) == len(set(truth.values())), "Non-bijective placement")
    expected = Counter()
    for role, doc in [("source_a", a), ("source_b", b)]:
        translation = {}
        for pointer, original in inventory(doc).items():
            placed, ref = truth[role, pointer]
            item = dict(original)
            translation[item["bom-ref"]] = ref
            item["bom-ref"] = ref
            if (role, pointer) == ("source_a", focus):
                hashes = [h for h in item["hashes"] if h["alg"] == "SHA-256"]
                require(len(hashes) == 1 < len(item["hashes"]), "Digest change missing")
                item["hashes"] = hashes
                twin = b["components"][0]
                require(item["purl"] == twin["purl"] and item["hashes"] != twin["hashes"], "Invalid twin")
            require(actual[placed] == item, "Wrong component at " + placed)
        require(not set(translation) & set(translation.values()), "IDs reused")
        for (u, v), count in edges(doc).items():
            expected[translation[u], translation[v]] += count
    require(expected == edges(out), "Changed control graph")


def audit(records, docs, cache, ledger, mergers=None):
    prior = json.loads(MANIFEST.with_name("phase07-comparison.json").read_bytes())
    expected = prior["executables"]
    if mergers:
        require(mergers["rc3"] == expected["candidate"] and
                mergers["phase09_sha256"] == sha(MANIFEST.with_name("phase09-results.json").read_bytes()),
                "Unexpected Phase 10 baseline")
        expected = {"baseline": mergers["rc3"], "candidate": mergers["candidate"]}
        previous = json.loads(MANIFEST.with_name("phase08-results.json").read_bytes())
        for group, old in zip(ledger["projects"], previous["projects"], strict=True):
            require(group["id"] == old["id"], "Source changed")
            for row, ref in zip(group["trials"], old["trials"], strict=True):
                require(row["merged_sha256"] == ref["merged_sha256"] and row["edit"] == ref["edit"]
                        and row["baseline"] == ref["candidate"], "Phase 08 reference mismatch")
    require(ledger["executables"] == expected, "Unexpected study binaries")
    require(ledger["manifest_sha256"] == sha(MANIFEST.read_bytes()), "Manifest changed")
    for name in ledger["executables"]:
        require(summarize(ledger["projects"], name) == ledger["summary"][name], "Summary mismatch")
    validator = schema_checker(cache)
    distinct, changed = set(), set()
    totals = Counter()
    for entry, doc, group in zip(records, docs, ledger["projects"], strict=True):
        require(entry["id"] == group["id"], "Unexpected project")
        for fixture, row in zip(generate(doc, entry), group["trials"], strict=True):
            a, b, out, truth, focus, edit = fixture
            case = edit["case"]
            require(row["edit"] == edit and sha(dump(out)) == row["merged_sha256"], "Ledger changed")
            require(sha(dump(b)) == group["companion_sha256"], "Companion changed")
            if case == "clean":
                require(validator.is_valid(b) and validator.is_valid(out), "Invalid clean document")
                check_base(a, b, out, truth, focus)
                baseline = edges(out)
                controls = out
                ids = {n["bom-ref"] for n in inventory(out).values()}
                key = {n["bom-ref"]: truth["source_a", p][1] for p, n in inventory(a).items()}
                totals["placements_per_clean_round"] += len(truth)
            elif case in EXPECTED:
                current = edges(out)
                require({k: v for k, v in out.items() if k != "dependencies"} ==
                        {k: v for k, v in controls.items() if k != "dependencies"}, "Inventory changed")
                i = int(edit["declaration"].split("/")[-1])
                old = a["dependencies"][i]
                require(old["ref"] == edit["old_from"] and old["dependsOn"][edit["index"]] == edit["old_to"],
                        "Incorrect source label")
                lost = (key[edit["old_from"]], key[edit["old_to"]])
                require(baseline - current == Counter([lost]), "Unexpected deleted edge")
                new = edit["new_to"]
                require(current - baseline == (Counter([(lost[0], new)]) if new else Counter()),
                        "Unexpected added edge")
                if new:
                    require((new in ids) == (case != "dangling") and (lost[0], new) not in baseline,
                            "Incorrect replacement")
                    require(out["dependencies"][i]["dependsOn"][edit["index"]] == new, "Incorrect pointer")
                if case == "twin":
                    require(new == truth["source_b", "/components/0"][1], "Wrong build")
                distinct.add(row["merged_sha256"])
                changed.add((entry["id"], lost))
                totals[case] += 1
                totals["fallbacks"] += int(edit.get("companion_fallback", False))
            else:
                require(sha(dump(a)) == group["weak_sha256"], "Weak input mismatch")
                restored = deepcopy(a)
                inventory(restored)[focus]["hashes"] = inventory(doc)[focus]["hashes"]
                require(restored == doc, "Ambiguity probe changed other evidence")
                require(row["merged_sha256"] == group["trials"][0 if case == "weak_clean" else 10]["merged_sha256"],
                        "Different probe output")
    require(len(distinct) == 1000 and len(changed) == 400, "Edited edges repeated")
    totals.update(distinct_outputs=len(distinct), distinct_original_edges=len(changed))
    return dict(totals)


def pair_control(exe, left, right, docs, cache, validator, temp):
    inputs = [docs[left], docs[right]]
    out = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "metadata": {}, "components": [], "dependencies": []}
    records, truth = [], {}
    for role, doc in zip(("source_a", "source_b"), inputs):
        ids = {}
        for pointer, old in inventory(doc).items():
            new = dict(old)
            token = sha((role + pointer).encode())
            new["bom-ref"] = ids[old["bom-ref"]] = "pair-" + token[:18]
            if role == "source_a" and pointer == ROOT:
                out["metadata"]["component"] = new
                truth[role, pointer] = ROOT, new["bom-ref"]
            else:
                records.append((token, role, pointer, new))
        for row in doc["dependencies"]:
            out["dependencies"].append({"ref": ids[row["ref"]],
                                        "dependsOn": [ids[k] for k in row.get("dependsOn", [])]})
    for i, (_, role, pointer, new) in enumerate(sorted(records)):
        out["components"].append(new)
        truth[role, pointer] = f"/components/{i}", new["bom-ref"]
    check_base(*inputs, out, truth)
    require(validator.is_valid(out), "Invalid clean pair")
    dest = temp / "pair.json"
    dest.write_bytes(dump(out))
    paths = [cache / (s + ".json") for s in (left, right)] + [dest]
    r = score(exe, paths, truth, ROOT, {"case": "clean"})
    return dict(merged_sha256=sha(dest.read_bytes()), nodes=len(truth), **r)


def real_pairs(exe, records, raw, cache):
    # Greedy disjoint pairs, most raw PURLs in common first. Retain both occurrences.
    docs = {r["sha256"]: d for r, d in zip(records, raw)}
    names = {r["sha256"]: r["id"] for r in records}
    urls = {s: {c["purl"] for c in inventory(d).values() if c.get("purl")} for s, d in docs.items()}
    pairs = sorted((-len(urls[a] & urls[b]), a, b) for a in docs for b in docs if a < b)
    validator = schema_checker(cache)
    seen, reports = set(), []
    with tempfile.TemporaryDirectory() as tmp:
        for neg, a, b in pairs:
            if a in seen or b in seen:
                continue
            seen.update([a, b])
            report = pair_control(exe, a, b, docs, cache, validator, Path(tmp))
            reports.append(dict(left=names[a], right=names[b], common_purls=-neg, **report))
    require(len(seen) == 100, "Incomplete pairing")
    return reports


def main():
    ap = argparse.ArgumentParser()
    for name in ("candidate", "cache", "ledger", "output"):
        ap.add_argument(name, type=Path)
    ap.add_argument("--mergers", type=Path, help="Phase 10 paired merger ledger, for RC3 vs RC4")
    args = ap.parse_args()
    data = json.loads(args.ledger.read_bytes())
    require(sha(args.candidate.read_bytes()) == data["executables"]["candidate"], "Candidate changed")
    records = corpus(args.cache, False)
    docs = [json.loads((args.cache / (r["sha256"] + ".json")).read_bytes()) for r in records]
    checks = audit(records, docs, args.cache, data,
                   json.loads(args.mergers.read_bytes()) if args.mergers else None)
    print(checks, flush=True)
    pairs = real_pairs(args.candidate.resolve(), records, docs, args.cache)
    print(Counter(p["verdict"] for p in pairs), "wrong", sum(len(p["wrong"]) for p in pairs))
    result = dict(checked_ledger=sha(args.ledger.read_bytes()), checks=checks, real_pairs=pairs)
    args.output.write_bytes((json.dumps(result, indent=2) + "\n").encode())


if __name__ == "__main__":
    main()
