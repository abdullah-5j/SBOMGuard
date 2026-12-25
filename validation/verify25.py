"""Post-study cross-check using SQLite recursion and the original evidence ZIP."""
import argparse
import gzip
import hashlib
import json
import sqlite3
import zipfile
from collections import Counter
from functools import lru_cache
from pathlib import Path

from packageurl import PackageURL

HERE = Path(__file__).resolve().parent


def require(ok, name):
    if not ok:
        raise ValueError(name)


@lru_cache(maxsize=None)
def normalize(value):
    if value:
        parsed = PackageURL.from_string(value)
        if parsed.version:
            return parsed.to_string()
    return None


def reached(db, doc, root, stop):
    stack = list(doc.get("components", []))
    if doc.get("metadata", {}).get("component"):
        stack.append(doc["metadata"]["component"])
    names = {}
    while stack:
        component = stack.pop()
        stack.extend(component.get("components", []))
        names[component.get("bom-ref")] = normalize(component.get("purl"))
    require(root in names, root)
    db.execute("DELETE FROM link")
    db.executemany("INSERT OR IGNORE INTO link VALUES (?, ?)",
                   ((r["ref"], child) for r in doc.get("dependencies", [])
                    for child in r.get("dependsOn", [])))
    rows = db.execute("""
        WITH RECURSIVE visit(id) AS (
          VALUES (?)
          UNION
          SELECT link.b FROM visit JOIN link ON link.a = visit.id WHERE link.b IS NOT ?
        )
        SELECT id FROM visit WHERE id <> ?
    """, (root, stop, root))
    return {names[ref] for ref, in rows} - {None}


def verify(archive):
    def load(key):
        return json.loads((HERE / f"phase25-{key}.json").read_bytes())

    def checked(path, expected):
        raw = archive.read(path)
        require(hashlib.sha256(raw).hexdigest() == expected, path)
        return raw

    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE link(a TEXT, b TEXT, PRIMARY KEY(a, b)) WITHOUT ROWID")
    before = {}
    for item in load("sources")["inputs"]:
        src = json.loads(checked("cache/" + item["id"] + ".json", item["hash"]))
        before[item["id"]] = reached(db, src, src["metadata"]["component"]["bom-ref"], None)
    labels, reports = load("labels"), load("reports")
    counts = Counter()
    for case in labels["cases"]:
        name = case["file"]
        prefix = "runs/" if "merger_exit" in case else "controls/"
        merged = json.loads(checked(prefix + name, case["sha256"]))
        report = json.loads(gzip.decompress(checked("reports/" + name + ".gz", reports[name])))
        expected = Counter()
        for i, key in enumerate(("left", "right")):
            src = before[case[key]]
            dest = reached(db, merged, case["roots"][i], case["roots"][1-i])
            for code, changes in (("SG008", dest - src), ("SG009", src - dest)):
                expected.update((("source_a", "source_b")[i], code, p) for p in changes)
        planted = Counter((role, code, labels["purls"][idx]) for role, code, idx in case["truth"])
        observed = Counter((f["module"], f["code"], normalize(f["details"]["to"]["purl"]))
                           for f in report["report"]["findings"] if f["code"] in {"SG008", "SG009"})
        require(expected == planted == observed, name)
        counts[prefix] += expected.total()
    db.close()
    print(len(labels["cases"]), "cases agree with SQL traversal", dict(counts))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    with zipfile.ZipFile(parser.parse_args().archive) as z:
        verify(z)
