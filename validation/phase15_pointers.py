"""Independent cross-check of selected pointer strings in unmodified reports."""
import argparse
import gzip
import json
from pathlib import Path
from phase09_run import require, sha
from phase11_labels import read
from phase15_run import locked


def check(root, reports):
    _, labels, binary = locked(root)
    index = read(reports/"index.json")
    require(binary == index["binary"] and sha(root/"labels.json")==index["labels"], "Run mismatch")
    selections = sources = 0
    wrong = []
    for row in labels["cases"]:
        name = row["file"]
        p = reports/(name+".gz")
        require(sha(p)==index["reports"][name], name)
        raw = gzip.decompress(p.read_bytes())
        if b'"selected":"/' not in raw:
            continue
        merged = root/"controls"/name
        require(sha(merged)==row["sha256"], name)
        d = read(merged)
        lookup = {"/metadata/component": d["metadata"]["component"]["bom-ref"]}
        lookup.update({f"/components/{j}":n["bom-ref"] for j,n in enumerate(d["components"])})
        for m in json.loads(raw)["report"]["mappings"]:
            if not m["selected"]:
                continue
            selections += 1
            actual = lookup[m["selected"]]
            for s in m["sources"]:
                sources += 1
                i = 0 if s["pointer"]=="/metadata/component" else int(s["pointer"].split("/")[-1])+1
                expected = "sg11-"+s["document"][-1]+"-"+str(i)
                if expected != actual or expected==row.get("removed"):
                    wrong.append((name,expected,actual))
    print("Raw pointer selections", selections, "source occurrences", sources, "wrong",len(wrong))
    print(wrong[:8])


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("root",type=Path)
    ap.add_argument("reports",type=Path)
    args=ap.parse_args()
    check(args.root,args.reports)
