"""Score frozen reports against the precomputed independent labels."""
import argparse
from collections import Counter, defaultdict
import gzip
import json
from pathlib import Path

from phase09_audit import Inventory, ROLES, package
from phase09_run import HERE, require, sha, write
from phase11_labels import cohort, newref, read
from phase11_run import case_path

CODES = ("SG008", "SG009")


def pointer(doc, path):
    for k in path.split("/")[1:]:
        doc = doc[int(k)] if isinstance(doc, list) else doc[k]
    return doc


def validate_chain(chain, role, graph, doc, head, stop=None):
    require(chain, "Empty path")
    ref = head
    for link in chain:
        u, v = link["from"], link["to"]
        slot = v["reference"]
        require(link["document"] == role and link["relation"] == "dependsOn", "Wrong role or relation")
        require(u["bom_ref"] == ref and graph.references[slot] == (ref, v["bom_ref"]), "Broken path")
        require(u["reference"] == slot.rsplit("/dependsOn/", 1)[0] + "/ref", "Wrong declaration")
        for endpoint in [u, v]:
            node = pointer(doc, endpoint["definition"])
            require(node == graph.ids[endpoint["bom_ref"]] and endpoint["name"] == node["name"]
                    and pointer(doc, endpoint["reference"]) == node["bom-ref"], "Wrong endpoint")
        ref = v["bom_ref"]
        require(ref != stop, "Crossed root boundary")
    return graph.labels[ref]


def claim(f, graphs, docs, roots):
    i = ROLES.index(f["module"])
    gain = f["code"] == "SG008"
    k = 2 if gain else i
    dest = validate_chain(f["after" if gain else "before"], "merged" if gain else ROLES[i],
                          graphs[k], docs[k], roots[i] if gain else graphs[i].root["bom-ref"],
                          roots[1-i] if gain else None)
    require(dest == package(f["details"]["to"].get("purl")), "Mislabeled destination")
    peer = f.get("other_source_path")
    if peer:
        require(gain and dest and dest == validate_chain(peer, ROLES[1-i], graphs[1-i], docs[1-i],
                graphs[1-i].root["bom-ref"]), "Inconsistent peer")
    return dest


def placements(row, report, graphs, docs):
    expected = {}
    for i, role in enumerate(ROLES):
        for j, node in enumerate(graphs[i].nodes):
            loc = "/metadata/component" if not j else "/components/" + str(j-1)
            expected[role, loc] = newref(i, j)
    wrong, seen, checked = [], set(), 0
    for m in report.get("mappings", []):
        selected = m["selected"]
        if m["status"] == "exact":
            require(len(m["candidates"]) == 1, "Exact candidate count")
            selected = m["candidates"][0]
        if selected is None:
            continue
        for s in m["sources"]:
            key = s["document"], s["pointer"]
            target = expected[key]
            require(key not in seen, "Repeated placement")
            seen.add(key)
            checked += 1
            if (target == row.get("removed") or selected["document"] != "merged" or
                    selected["bom_ref"] != target or pointer(docs[2], selected["pointer"])["bom-ref"] != target
                    or pointer(docs[ROLES.index(key[0])], key[1])["bom-ref"] != s["bom_ref"]):
                wrong.append([*key, target, selected["bom_ref"]])
    return dict(occurrences=len(expected), assignments=checked, wrong=wrong)


def score(row, record, src, path, purls):
    rep = record["report"]
    findings = rep.get("findings", [])
    flags = [f for f in findings if f["code"] in CODES]
    out = dict(file=row["file"], left=row["left"], right=row["right"], mode=row["mode"],
               real="merger_exit" in row, valid=row.get("valid"), scope=row["scope"],
               verdict=rep.get("verdict", "InputError"), default=record["default"], strict=record["strict"],
               codes=dict(Counter(f["code"] for f in findings)))
    if row["scope"] in ("merger_error", "unreadable"):
        return out
    g = Inventory(path)
    ids = {f["details"]["id"] for f in findings if f["code"] == "SG001"}
    refs = {(f["details"]["id"], f["details"]["path"]) for f in findings if f["code"] == "SG002"}
    out.update(duplicates=len(g.duplicates), duplicate_hits=len(g.duplicates & ids),
               duplicate_extra=len(ids-g.duplicates), dangling=len(g.dangling),
               dangling_hits=len(g.dangling & refs), dangling_extra=len(refs-g.dangling))
    if row["scope"] != "scored":
        return out
    graphs = [s[0] for s in src] + [g]
    docs = [s[1] for s in src] + [read(path)]
    missing = (graphs[0].purls | graphs[1].purls) - g.purls
    missing_flags = {package(f["details"].get("purl")) for f in findings if f["code"] == "SG003"} - {None}
    if not out["real"]:
        out.update(placements(row, rep, graphs, docs))
        if row["mode"] == "removal":
            require(missing == ({row["target"]} if row["absent"] else set()), "Unexpected missing URL")
    expected = {(role, code, purls[i]) for role, code, i in row["truth"]}
    found, invalid, unsupported, peers = set(), [], 0, 0
    for f in flags:
        try:
            dest = claim(f, graphs, docs, row["roots"])
        except (ValueError, KeyError, IndexError, TypeError) as e:
            invalid.append(str(e))
            continue
        if not dest:
            unsupported += 1
            continue
        peers += bool(f.get("other_source_path"))
        found.add((f["module"], f["code"], dest))
    hits = expected & found
    out.update(tp=len(hits), fp=len(found-expected)+len(invalid), fn=len(expected-found),
               predicted=bool(flags), actual=bool(expected), invalid=invalid,
               unsupported=unsupported, peers=peers, missing=len(missing),
               missing_hits=len(missing & missing_flags), missing_extra=len(missing_flags-missing),
               missed_absent=sum(p in missing for _, _, p in expected-found),
               missed_examples=[list(x) for x in sorted(expected-found)[:2]],
               extra_examples=[list(x) for x in sorted(found-expected)[:2]],
               gain_expected=sum(c == "SG008" for _, c, _ in expected),
               gain_hits=sum(c == "SG008" for _, c, _ in hits),
               roles={role:[sum(k == role for k, _, _ in events) for events in
                             (hits, found-expected, expected-found)] for role in ROLES})
    return out


def rate(a, b):
    return round(a / b, 7) if b else None


def metrics(tp, fp, fn, tn=None):
    result = dict(tp=tp, fp=fp, fn=fn, precision=rate(tp, tp+fp), recall=rate(tp, tp+fn))
    if tn is not None:
        result.update(tn=tn, fpr=rate(fp, fp+tn))
    return result


def summary(rows):
    ok = [r for r in rows if r["scope"] == "scored"]
    pos = [r for r in ok if r["actual"]]
    neg = [r for r in ok if not r["actual"]]
    def total(k, group=ok):
        return sum(r.get(k, 0) for r in group)
    def blocked(k):
        return dict(all=sum(r[k] == 1 for r in rows), positive=sum(r[k] == 1 for r in pos),
                    negative=sum(r[k] == 1 for r in neg), errors=sum(r[k] not in (0, 1) for r in rows))
    tp, fp = total("predicted", pos), total("predicted", neg)
    return dict(n=len(rows), scored=len(ok), valid=total("valid", [r for r in rows if r["valid"]]),
                verdicts=dict(Counter(r["verdict"] for r in rows)),
                scopes=dict(Counter(r["scope"] for r in rows)),
                events=metrics(total("tp"), total("fp"), total("fn")),
                outputs=metrics(tp, fp, len(pos)-tp, len(neg)-fp),
                default=blocked("default"), strict=blocked("strict"),
                assignments=total("assignments"), occurrences=total("occurrences"),
                wrong=sum(len(r.get("wrong", [])) for r in ok),
                invalid=sum(len(r["invalid"]) for r in ok),
                unscored_flags=sum(r["codes"].get(c, 0) for c in CODES for r in rows if r['scope'] != 'scored'),
                findings=dict(sum((Counter(r["codes"]) for r in rows), Counter())),
                **{k:total(k) for k in ["gain_expected", "gain_hits", "peers", "unsupported",
                    "missing", "missing_hits", "missing_extra", "missed_absent"]},
                **{k:total(k, rows) for k in ["duplicates", "duplicate_hits", "duplicate_extra",
                    "dangling", "dangling_hits", "dangling_extra"]})


def aggregate(rows, c):
    real, controls = ([r for r in rows if r["real"] == flag] for flag in [True, False])
    groups, eco = defaultdict(list), defaultdict(list)
    ecosystem = {r["id"]:r["ecosystem"] for r in c["inputs"]}
    for r in real:
        a, b = [ecosystem[r[k]] for k in ["left", "right"]]
        groups["same" if a == b else "cross"].append(r)
        groups[r["mode"]].append(r)
        if r["scope"] == "scored":
            for e, role in zip([a, b], ROLES):
                eco[e].append(r["roles"][role])
    return dict(real=summary(real), valid_only=summary([r for r in real if r["valid"]]),
                controls=summary(controls), strata={k:summary(g) for k,g in groups.items()},
                by_source={k:metrics(*map(sum, zip(*g))) for k,g in eco.items()},
                interventions={m:summary([r for r in controls if r["mode"] == m])
                               for m in sorted({r["mode"] for r in controls})})


def calculate(root):
    c = cohort(root)
    lock = read(HERE / "phase11-lock.json")
    for k, p in [("labels", root / "labels.json"), ("cohort", root / "cohort.json"),
                 ("labeler", HERE / "phase11_labels.py"), ("reader", HERE / "phase09_audit.py")]:
        require(sha(p) == lock[k], "Changed " + k)
    labels = read(root / "labels.json")
    index = read(root / "reports/index.json")
    sources = {}
    for r in c["inputs"]:
        path = root / "cache" / (r["id"] + ".json")
        sources[r["id"]] = Inventory(path), read(path)
    rows = []
    for row in labels["cases"]:
        path = case_path(root, row)
        if row["scope"] == "merger_error":
            record = dict(report=dict(verdict="MergerError"), default=None, strict=None)
        else:
            p = root / "reports" / (row["file"] + ".gz")
            require(sha(p) == index[row["file"]] and sha(path) == row["sha256"], row["file"])
            record = json.loads(gzip.decompress(p.read_bytes()))
        rows.append(score(row, record, [sources[row[k]] for k in ("left", "right")], path, labels["purls"]))
    return dict(lock=lock, tools=labels["tools"], skipped=labels["skipped"], **aggregate(rows, c)), rows


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("workspace", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    results, rows = calculate(args.workspace)
    for key, obj in [("results", results), ("cases", rows)]:
        path = HERE / ("phase11-" + key + ".json")
        if args.check:
            require(read(path) == obj, "Different " + key)
        else:
            write(path, obj)
    for k, part in [("real", results["real"]), *results["interventions"].items()]:
        print(k, part["events"], part["outputs"], part["invalid"], part["wrong"])
