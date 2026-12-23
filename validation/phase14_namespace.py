"""Exercise the pinned sbomasm binary with synthetic, schema-checked CycloneDX 1.6 pairs."""
import argparse
from pathlib import Path
from collections import Counter
import os
import subprocess

from mergers import run
from phase09_audit import Inventory
from phase09_run import HERE, require, sha, write
from phase11_labels import read
from study import schema_checker


def node(ref, scope, version="1.0.0", kind="library"):
    prefix = ("%40" + scope + "/") if scope else ""
    n = {"type":kind, "name":"expect", "version":version, "bom-ref":ref,
         "purl":f"pkg:npm/{prefix}expect@{version}"}
    if scope:
        n["group"] = "@" + scope
    return n


def fixture(name, nodes):
    root = dict(type="application",name=name,version="1.0.0")
    root["bom-ref"] = name
    links = [dict(ref=name,dependsOn=[n["bom-ref"] for n in nodes[:1]])]
    for i, n in enumerate(nodes):
        links.append(dict(ref=n["bom-ref"], dependsOn=[m["bom-ref"] for m in nodes[i+1:i+2]]))
    return dict(bomFormat="CycloneDX",specVersion="1.6",version=1,
                metadata=dict(component=root),components=nodes,dependencies=links)


def probe(folder, tool, checker):
    modes = ("asm-flat","asm-assembly","asm-hier")
    folder.mkdir(parents=True,exist_ok=False)
    rows = []
    scoped = node("s","jest")
    plain = node("u",None)
    variants = {
        "scoped_first":([scoped,plain],[]),
        "plain_first":([plain,scoped],[]),
        "separate_sources":([scoped],[plain]),
        "different_scopes":([scoped,node("t","other")],[]),
        "different_version":([scoped,node("u",None,"2.0.0")],[]),
        "different_type":([scoped,node("u",None,kind="framework")],[]),
        "same_coordinate":([scoped],[node("t","jest")]),
    }
    for key, (first,second) in variants.items():
        base = folder/key
        base.mkdir()
        src = []
        for name, group in [("a",first),("b",second)]:
            doc = fixture(name,group)
            require(checker.is_valid(doc), "Invalid fixture")
            path = base/(name+".json")
            write(path,doc)
            src.append(Inventory(path))
            if key == "scoped_first":
                require(read(HERE.parent/"examples/phase14"/path.name)==doc, "Fixture drift")
        expected = src[0].purls | src[1].purls
        for order in ("ab","ba"):
            for mode in modes:
                r = run((*order,mode,base,{"asm":str(tool)},base))
                require(r["merger_exit"] == 0, str(r))
                g = Inventory(base/r["file"])
                losses, gains = [], []
                broken = bool(g.duplicates or g.dangling)
                for j,s in enumerate([] if broken else src):
                    ref,block = g.locate(s.root),g.locate(src[1-j].root)
                    require(ref and block and not g.duplicates and not g.dangling,"Unresolved graph")
                    before=set(s.paths(s.root["bom-ref"],set()))
                    after=set(g.paths(ref,{block}))
                    losses.extend(sorted(before-after))
                    gains.extend(sorted(after-before))
                rows.append(dict(case=key,order=order,mode=mode,retained=sorted(g.purls),
                                 missing=sorted(expected-g.purls),duplicate_ids=sorted(g.duplicates),
                                 dangling=len(g.dangling),lost=None if broken else losses,gained=None if broken else gains,
                                 self_links=sum(x==y for x,y in g.references.values())))
    return rows


if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("schemas",type=Path)
    ap.add_argument("output",type=Path)
    ap.add_argument("--check",action="store_true")
    args=ap.parse_args()
    binary=Path(os.environ["ASM_BIN"]).resolve()
    digest=sha(binary)
    require(digest==read(HERE/"phase13-labels.json")["tools"]["launchers"]["asm"],"Wrong tool")
    commit="ec861eedc240d4292e5d7929403499d318be4631"
    require(commit in subprocess.check_output([binary,"version"],text=True), "Wrong revision")
    rows=probe(args.output.resolve(),binary,schema_checker(args.schemas))
    dest=HERE/"phase14-namespace.json"
    data=dict(binary=digest,commit=commit,rows=rows)
    if args.check:
        require(data==read(dest),"Probe drift")
    else:
        write(dest,data)
    print(len(rows),Counter(x["case"] for x in rows if x["missing"]))
