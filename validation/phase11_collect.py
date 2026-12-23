"""Screen public inputs before running SBOMGuard. No verifier calls in this module."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import subprocess
from urllib.request import urlopen
from urllib.parse import urlparse
from phase09_run import HERE, sha, write, require
from phase09_audit import Inventory
from study import schema_checker

POOL = json.loads((HERE/"phase11-pool.json").read_bytes())
FILES = {"npm": ("package-lock.json","package.json"), "go": ("go.mod","go.sum"),
         "rust": ("Cargo.lock","Cargo.toml"), "python": ("uv.lock","pyproject.toml")}
PLAN = "80261d2aec6cfc19e511e830ad6546b6b3863e69c35fc745b494936b2f721ed0"


def family(source):
    return source.lower().split("@")[0].split(":")[0]


def prior():
    old = json.loads((HERE/"sources.json").read_bytes())
    eight = json.loads((HERE/"phase08-sources.json").read_bytes())
    nine = json.loads((HERE/"phase09-sources.json").read_bytes())["inputs"]
    names = {"/".join(urlparse(r["url"]).path.split("/")[1:3]).lower() for r in old}
    names.update(r["repo"].lower() for r in eight)
    names.update(family(r["source"]) for r in nine)
    digests = {r["sha256"] for r in old + eight} | {r["hash"] for r in nine}
    artifacts = {f.get("sha256",f.get("value")) for r in nine for f in r["files"]}
    return names,digests,artifacts


def screen(root, tool, eco, validator):
    names,digests,artifacts = prior()
    log = root/(eco+".json")
    rows = json.loads(log.read_bytes()) if log.exists() else []
    accepted = [r for r in rows if r["status"]=="eligible"]
    for item in accepted:
        names.add(family(item["source"]))
        digests.add(item["hash"])
        artifacts.update(item["fingerprints"])
    for index,source in enumerate(POOL[eco]):
        if index < len(rows):
            require(rows[index]["source"]==source, "Edited pool prefix")
            continue
        if len(accepted)>=10:
            break
        name = eco+"-"+family(source).split("/")[-1].replace("_","-")
        row = dict(id=name,source=source,ecosystem=eco)
        try:
            require(family(source) not in names, "Earlier project or duplicate")
            dest = root/"cache"/(name+".json")
            args=["image","--image-src","remote","--platform","linux/amd64"]
            loc="docker.io/library/"+source
            files=[]
            if eco!="container":
                args=["fs"]
                repo,tag=source.split("@")
                loc="projects/"+name
                folder=root/loc
                folder.mkdir(parents=True,exist_ok=True)
                def fetch(f):
                    url=f"https://raw.githubusercontent.com/{repo}/{tag}/{f}"
                    path=folder/f
                    if not path.exists():
                        with urlopen(url,timeout=25) as stream:
                            data=stream.read(12_000_001)
                        require(len(data)<=12_000_000,"File over 12MB")
                        path.write_bytes(data)
                    return dict(file=f,url=url,sha256=sha(path))
                first,second=FILES[eco]
                if eco=="python":
                    try:files.append(fetch(first))
                    except Exception:files.append(fetch("poetry.lock"))
                else:files.append(fetch(first))
                files.append(fetch(second))
                require({p.name for p in folder.iterdir()}=={f['file'] for f in files},"Unexpected project files")
            proc=subprocess.run([tool,*args,"--format","cyclonedx","--disable-telemetry","--skip-version-check",
                "--offline-scan","--skip-db-update","--skip-java-db-update","--no-progress",
                "--cache-dir","cache-"+eco,"--output",str(dest),loc],cwd=root,capture_output=True,timeout=180)
            if proc.returncode:
                (root/(name+".log")).write_bytes(proc.stderr)
                raise ValueError("Inventory generation failed")
            doc=json.loads(dest.read_bytes())
            require(doc["specVersion"]=="1.6" and validator.is_valid(doc),"Schema")
            graph=Inventory(dest)
            require(graph.root and graph.root.get("bom-ref") in graph.ids and len(graph.nodes)==len(doc.get("components",[]))+1
                    and not doc.get("services") and not graph.dangling and len(graph.ids)==len(graph.nodes)
                    and not any(x.get("provides") for x in doc.get("dependencies",[])), "Graph structure")
            require(len(graph.nodes)<=650 and len(graph.references)>=2, "Size or edge count")
            reachable=graph.paths(graph.root["bom-ref"],set())
            counts=Counter(graph.labels.values())
            require(any(counts[k]==1 for k in reachable),"No unique reachable versioned URL")
            if eco=="container":
                files=[x for x in graph.root["properties"] if x["name"].split(":")[-1] in ("RepoDigest","ImageID")]
                require(len(files)>=2,"Image digest missing")
            fp=[f.get("sha256",f.get("value")) for f in files]
            require(not artifacts.intersection(fp) and sha(dest) not in digests,"Document or artifact overlap")
            names.add(family(source))
            digests.add(sha(dest))
            artifacts.update(fp)
            row.update(files=files,fingerprints=fp,hash=sha(dest),nodes=len(graph.nodes),edges=len(graph.references),
                       reachable=len(reachable),status="eligible")
            accepted.append(row)
        except Exception as ex:
            row["status"] = str(ex)[:90] if isinstance(ex,ValueError) or hasattr(ex,"code") else type(ex).__name__
        rows.append(row)
        write(log,rows)
        print(eco,len(accepted),name,row["status"],row.get("nodes",""),flush=True)
    return accepted


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("root",type=Path)
    ap.add_argument("trivy",type=Path)
    args=ap.parse_args()
    root,tool=args.root.resolve(),args.trivy.resolve()
    require(sha(HERE/"phase11-plan.md")==PLAN,"Protocol hash")
    require(sha(tool)=="e9f115fe62504938cabe510c16f2a0b0e960460213c23f06cddbae9ef9afeeaf","Trivy hash")
    (root/"cache").mkdir(exist_ok=True,parents=True)
    old=json.loads((HERE/"sources.json").read_bytes())
    for entry in old:
        if not entry["id"].endswith(".schema"): continue
        dest=root/(entry["id"]+".json")
        if not dest.exists():dest.write_bytes(urlopen(entry["url"],timeout=60).read())
        require(sha(dest)==entry["sha256"],"Schema changed")
    with ThreadPoolExecutor(5) as pool:
        groups=list(pool.map(lambda eco:screen(root,tool,eco,schema_checker(root)), POOL))
    require(all(len(g)==10 for g in groups),"Need additional inputs")
    rows=sum(groups,[])
    for f in ("id","hash","source"):
        require(len({r[f] for r in rows})==50,"Repeated "+f)
    fp=sum((r["fingerprints"] for r in rows),[])
    require(len(fp)==len(set(fp)),"Shared input files")
    pairs=[[g[i]["id"],g[i+1]["id"]] for g in groups for i in range(0,10,2)]
    pairs+=[[g[i]["id"],groups[(j+1)%5][i+1]["id"]] for j,g in enumerate(groups) for i in range(0,10,2)]
    write(root/"cohort.json",dict(protocol=PLAN,freeze=sha(HERE/"phase11-freeze.json"),pool=sha(HERE/"phase11-pool.json"),
          trivy=sha(tool),inputs=rows,pairs=pairs,
          exclusions=[r for e in POOL for r in json.loads((root/(e+".json")).read_bytes()) if r["status"]!="eligible"]))


if __name__=="__main__":
    main()
