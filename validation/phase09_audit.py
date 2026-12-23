"""Independent audit from raw CycloneDX definitions and references, not verifier mappings."""
import argparse
from collections import Counter, defaultdict, deque
from functools import lru_cache
import gzip
import json
from pathlib import Path

from packageurl import PackageURL
from phase09_run import sha, require, write

ROLES = ("source_a", "source_b")


@lru_cache(maxsize=None)
def package(value):
    if value:
        p = PackageURL.from_string(value)
        if p.version:
            return p.to_string()
    return None


def children(doc):
    for node in doc.get("components", []):
        yield node
        yield from children(node)


def key(node):
    return node.get("type") or node["kind"], node.get("group") or "", node["name"], node.get("version") or ""


class Inventory:
    def __init__(self, path):
        data = json.loads(path.read_bytes())
        self.root = data.get("metadata", {}).get("component")
        self.nodes = ([self.root, *children(self.root)] if self.root else []) + list(children(data))
        self.keys = {key(n) for n in self.nodes}
        self.purls = {package(n.get("purl")) for n in self.nodes} - {None}
        self.counts = Counter(n["bom-ref"] for n in self.nodes if n.get("bom-ref"))
        self.duplicates = {ref for ref, count in self.counts.items() if count > 1}
        self.ids = {n["bom-ref"]: n for n in self.nodes if self.counts[n.get("bom-ref")] == 1}
        self.labels = {ref: package(n.get("purl")) for ref, n in self.ids.items()}
        self.adj = defaultdict(list)
        self.dangling = set()
        self.direct = set()
        self.references = {}
        for i, row in enumerate(data.get("dependencies", [])):
            u = row["ref"]
            base = f"/dependencies/{i}"
            if u not in self.counts:
                self.dangling.add((u, base + "/ref"))
            for j, v in enumerate(row.get("dependsOn", [])):
                slot = f"{base}/dependsOn/{j}"
                self.references[slot] = (u, v)
                if v not in self.counts:
                    self.dangling.add((v, slot))
                if u in self.ids and v in self.ids:
                    self.adj[u].append((v, slot))
                    if self.labels[u] and self.labels[v]:
                        self.direct.add((self.labels[u], self.labels[v]))

    def locate(self, root):
        # A unique preserved root label can be followed even if it carries no version.
        nodes = [n for n in self.nodes if key(n) == key(root)
                 and package(n.get("purl")) == package(root.get("purl"))]
        if len(nodes) == 1 and nodes[0].get("bom-ref") in self.ids:
            return nodes[0]["bom-ref"]
        return None

    def paths(self, start, blocked):
        seen = {start}
        todo = deque([(start, [])])
        result = {}
        while todo:
            u, path = todo.popleft()
            for v, slot in self.adj[u]:
                if v in seen or v in blocked:
                    continue
                seen.add(v)
                chain = path + [slot]
                if self.labels[v]:
                    result.setdefault(self.labels[v], chain)
                todo.append((v, chain))
        return result

    def witness(self, path):
        return [{"from": self.ids[u]["name"], "to": self.ids[v]["name"], "slot": slot}
                for slot in path for u, v in [self.references[slot]]]


def audit(sources, out, findings):
    duplicates = {f["details"]["id"] for f in findings if f["code"] == "SG001"}
    dangling = {(f["details"]["id"], f["details"]["path"]) for f in findings if f["code"] == "SG002"}
    roots = [out.locate(s.root) for s in sources]
    missing = (sources[0].purls | sources[1].purls) - out.purls
    source_edges = sources[0].direct | sources[1].direct
    result = dict(duplicate_ids=len(out.duplicates), duplicate_hits=len(duplicates & out.duplicates),
                  extra_duplicate_flags=len(duplicates - out.duplicates), dangling=len(out.dangling),
                  dangling_hits=len(dangling & out.dangling), missing_purls=len(missing))
    missing_reports = [f["details"] for f in findings if f["code"] == "SG003"]
    missing_flags = {package(f.get("purl")) for f in missing_reports} - {None}
    result["missing_purl_hits"] = len(missing & missing_flags)
    result["absent_keys_without_purl"] = sum(not f.get("purl") and key(f) not in out.keys
        and any(key(f) in src.keys for src in sources) for f in missing_reports)
    result["missing_examples"] = sorted(missing)[:2]
    result["duplicate_examples"] = sorted(out.duplicates)[:2]
    result["missing_key_reports"] = len(missing_reports)
    # Do not infer edge loss when a duplicate ID or dangling reference makes the graph ill-defined.
    if out.duplicates or out.dangling:
        return dict(result, scope="broken_references")
    lost = source_edges - out.direct
    added = out.direct - source_edges
    root_labels = {package(s.root.get("purl")) for s in sources}
    added = {edge for edge in added if not set(edge) <= root_labels}
    reported_lost, reported_added = set(), set()
    for f in findings:
        if f["code"] not in ("SG004", "SG005", "SG006"):
            continue
        for side, dest in [("before", reported_lost), ("after", reported_added)]:
            for link in f[side]:
                graph = out if side == "after" else sources[ROLES.index(link["document"])]
                u, v = graph.references[link["to"]["reference"]]
                dest.add((graph.labels[u], graph.labels[v]))
    result.update(direct_expected=len(source_edges), direct_lost=len(lost), direct_added=len(added),
                  direct_hits=len(lost & reported_lost) + len(added & reported_added),
                  direct_examples=[list(x) for x in sorted(lost | added)])
    if None in roots or roots[0] == roots[1]:
        return dict(result, scope="root_unresolved")
    # Count root-to-versioned-package membership once, regardless of how many paths lead there.
    expected = {}
    for i, (role, src) in enumerate(zip(ROLES, sources)):
        before = src.paths(src.root["bom-ref"], set())
        after = out.paths(roots[i], {roots[1-i]})
        for code, first, second, graph in (("SG008", after, before, out), ("SG009", before, after, src)):
            for dest in sorted(set(first) - set(second)):
                expected[role, code, dest] = graph.witness(first[dest])
    observed = set()
    unsupported = 0
    for f in findings:
        if f["code"] not in ("SG008", "SG009"):
            continue
        gain = f["code"] == "SG008"
        i = ROLES.index(f["module"])
        graph = out if gain else sources[i]
        links = f["after" if gain else "before"]
        ref = roots[i] if gain else sources[i].root["bom-ref"]
        for link in links:
            pair = (ref, link["to"]["bom_ref"])
            require(link["from"]["bom_ref"] == ref and graph.references[link["to"]["reference"]] == pair,
                    "Invalid path evidence")
            ref = pair[1]
        dest = graph.labels[ref]
        if dest:
            observed.add((f["module"], f["code"], dest))
        else:
            unsupported += 1
    hits = observed.intersection(expected)
    # Check the traversal a second way. Propagate root membership through the
    # raw declarations until stable, without using adjacency or path witnesses.
    def closure(graph, root, block):
        reached = {root}
        pairs = list(graph.references.values())
        while True:
            delta = {v for u, v in pairs if u in reached and v != block} - reached
            if not delta:
                return {graph.labels[v] for v in reached if v != root} - {None}
            reached.update(delta)

    check = set()
    for i, (role, src) in enumerate(zip(ROLES, sources)):
        old = closure(src, src.root["bom-ref"], None)
        new = closure(out, roots[i], roots[1-i])
        check.update((role, "SG008", x) for x in new - old)
        check.update((role, "SG009", x) for x in old - new)
    require(check == set(expected), "Independent closure mismatch")
    result["paths"] = [[role, code, label, (role, code, label) in hits]
                       for role, code, label in sorted(expected)]
    examples = []
    for match in (False, True):
        for item, path in sorted(expected.items(), key=lambda kv: (len(kv[1]), kv[0])):
            if (item in hits) == match:
                examples.append(dict(role=item[0], code=item[1], purl=item[2], path=path, detected=match))
                break
    return dict(result, scope="both_roots", new_paths=sum(k[1] == "SG008" for k in expected),
                lost_paths=sum(k[1] == "SG009" for k in expected), exact_paths=len(hits),
                unmatched_path_flags=len(observed - set(expected)), out_of_scope_flags=unsupported,
                path_examples=examples)


def main():
    ap = argparse.ArgumentParser()
    for name in ("cache", "runs", "reports", "output"):
        ap.add_argument(name, type=Path)
    args = ap.parse_args()
    data = json.loads((args.reports / "scores.json").read_bytes())
    inputs = {}
    for name, digest in data["hashes"].items():
        path = args.cache / (name + ".json")
        require(sha(path) == digest, "Input changed")
        src = inputs[name] = Inventory(path)
        require(not src.duplicates and not src.dangling and src.root["bom-ref"] in src.ids, name)
    for r in data["results"]:
        if r["verdict"] == "MergerError":
            continue
        path = args.runs / r["file"]
        require(sha(path) == r["sha256"], "Output changed")
        report = args.reports / (r["file"] + ".gz")
        findings = json.loads(gzip.decompress(report.read_bytes())) if report.exists() else []
        require(Counter(f["code"] for f in findings) == r.get("codes", {}), "Report mismatch")
        r["audit"] = audit([inputs[r["left"]], inputs[r["right"]]], Inventory(path), findings)
    # Keep one copy of each package URL and store its ordinal in the path ledger.
    labels = sorted({e[2] for r in data["results"] for e in r.get("audit", {}).get("paths", [])})
    lookup = {name: i for i, name in enumerate(labels)}
    data["path_purls"] = labels
    for row in data["results"]:
        for e in row.get("audit", {}).get("paths", []):
            e[2] = lookup[e[2]]
    rows = [r["audit"] for r in data["results"] if "audit" in r]
    print(Counter(r["scope"] for r in rows))
    print(sum((Counter({k: v for k, v in r.items() if type(v) is int}) for r in rows), Counter()))
    write(args.output, data)


if __name__ == "__main__":
    main()
