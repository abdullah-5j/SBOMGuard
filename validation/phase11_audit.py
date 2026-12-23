"""Public consistency checks and optional independent recount on the local evidence bundle."""
import argparse
from collections import Counter, defaultdict
import gzip
import json
from pathlib import Path

from phase09_audit import Inventory, package, ROLES
from phase09_run import HERE, sha, require
from phase11_labels import read, cohort
from phase11_score import aggregate


def audit(root=None):
    lock = read(HERE / "phase11-lock.json")
    c = read(HERE / "phase11-sources.json")
    for name, digest in [("sources.json", lock["cohort"]), ("labels.json", lock["labels"]),
                         ("plan.md", c["protocol"]), ("pool.json", c["pool"]), ("freeze.json", c["freeze"])]:
        require(sha(HERE / ("phase11-" + name)) == digest, name)
    require(sha(HERE / "phase11_labels.py") == lock["labeler"] and
            sha(HERE / "phase09_audit.py") == lock["reader"], "Label reader")
    labels = read(HERE / "phase11-labels.json")
    rows = read(HERE / "phase11-cases.json")
    totals = read(HERE / "phase11-results.json")
    require(len(rows) == len(labels["cases"]) == len({x["file"] for x in rows}) == 945, "Cases")
    require(all(totals[k] == v for k, v in aggregate(rows, c).items()), "Metrics differ")
    require(labels["cohort"] == lock["cohort"] and totals["lock"] == lock, "Lock")
    if root:
        require(cohort(root) == c and sha(root / "labels.json") == lock["labels"], "Local cohort")
    groups = defaultdict(list)
    detailed = Counter()
    for row, tag in zip(rows, labels["cases"]):
        require(all(row[k] == tag[k] for k in ("file", "scope", "left", "right", "mode")), "Alignment")
        if row["scope"] != "scored":
            require("truth" not in tag and "tp" not in row, "Unscored negative")
            continue
        require(row["actual"] == bool(tag["truth"]) and row["tp"]+row["fn"] == len(tag["truth"]),
                "Denominator")
        require(row["tp"]+row["fp"] == sum(row["codes"].get(k, 0) for k in ("SG008", "SG009")),
                "Unexpected duplicates, unsupported or missing claim")
        s = "same" if row["left"].split("-")[0] == row["right"].split("-")[0] else "cross"
        if row["real"]:
            groups[tuple(sorted([row["left"], row["right"]]))].append(row)
        else:
            detailed[row["mode"], s, "hits"] += row["tp"]
            detailed[row["mode"], s, "expected"] += len(tag["truth"])
        if not root:
            continue
        path = root / ("runs" if row["real"] else "controls") / row["file"]
        require(sha(path) == tag["sha256"], "Modified output")
        raw = json.loads(gzip.decompress((root / "reports" / (row["file"] + ".gz")).read_bytes()))
        # Independent comparison via destination fields only, after witness validation in the scorer.
        claims = {(f["module"], f["code"], package(f["details"]["to"]["purl"]))
                  for f in raw["report"]["findings"] if f["code"] in ("SG008", "SG009")}
        expected = {(role, k, labels["purls"][j]) for role, k, j in tag["truth"]}
        require((len(claims & expected), len(claims - expected), len(expected - claims)) ==
                (row["tp"], row["fp"], row["fn"]), "Direct recount")
        if row["missing_extra"]:
            g = Inventory(path)
            for f in raw["report"]["findings"]:
                if f["code"] != "SG003":
                    continue
                p = package(f["details"].get("purl"))
                if p not in g.purls:
                    continue
                hashes = {h["algorithm"]:h["value"] for h in f["details"]["hashes"]}
                candidates = [n for n in g.nodes if package(n.get("purl")) == p]
                require(p == "pkg:npm/mkdirp@3.0.1" and all(any(
                    h["alg"] in hashes and hashes[h["alg"]] != h["content"] for h in n.get("hashes", []))
                    for n in candidates), "Check additional SG003 evidence")
                detailed["conflicts"] += 1
    print("Pairs with expected and detected events", sum(any(x["actual"] for x in p) for p in groups.values()),
          sum(any(x["predicted"] for x in p) for p in groups.values()), "of", len(groups))
    for mode in sorted(totals["interventions"]):
        print(mode, "same and cross", [(detailed[mode, s, "hits"], detailed[mode, s, "expected"])
                                      for s in ("same", "cross")])
    if root:
        require(detailed["conflicts"] == totals["real"]["missing_extra"], "SG003 recount")
        print("Hash conflicts verified", detailed["conflicts"])
    print("Phase 11 checks passed")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("workspace", type=Path, nargs="?")
    audit(ap.parse_args().workspace)
