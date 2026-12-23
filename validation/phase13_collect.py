"""Screen public inputs before running SBOMGuard. No verifier calls in this module."""
import argparse
import os
from itertools import combinations
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
from urllib.request import urlopen
from phase09_run import HERE, sha, write, require
from phase09_audit import Inventory
from phase11_collect import family, prior as previous
from study import schema_checker

POOL = json.loads((HERE/"phase13-pool.json").read_bytes())
FILES = {"npm": ("package-lock.json","package.json"), "go": ("go.mod","go.sum"),
         "rust": ("Cargo.lock","Cargo.toml"), "python": ("uv.lock","pyproject.toml")}
PLAN = "c4d940e419caefc64f3425b3fa9eb2bcb631f678a564cd20224a8ed03c223614"


def prior():
    names, docs, hashes = previous()
    for row in json.loads((HERE / "phase11-sources.json").read_bytes())["inputs"]:
        names.add(family(row["source"]))
        docs.add(row["hash"])
        hashes.update(row["fingerprints"])
    return names, docs, hashes


def generate(root, tool, eco, engine, args, dest, loc):
    env = dict(os.environ, SYFT_CHECK_FOR_APP_UPDATE="false", npm_config_ignore_scripts="true",
               npm_config_offline="true", npm_config_audit="false", npm_config_fund="false")
    if engine == "syft":
        cmd = [root/"tools/syft.exe","scan","dir:"+loc,"-q","-o","cyclonedx-json="+str(dest)]
    elif engine == "cyclonedx-npm":
        cmd = ["node",root/"tools/node_modules/@cyclonedx/cyclonedx-npm/bin/cyclonedx-npm-cli.js",
               "--package-lock-only","--ignore-npm-errors","--spec-version","1.6",
               "--flatten-components","--output-reproducible","-o",dest,loc+"/package.json"]
    else:
        cmd = [tool,*args,"--format","cyclonedx","--disable-telemetry","--skip-version-check",
               "--offline-scan","--skip-db-update","--skip-java-db-update","--no-progress",
               "--cache-dir","cache-"+eco,"--output",str(dest),loc]
    return subprocess.run(cmd,cwd=root,env=env,capture_output=True,timeout=240)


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
        if len(accepted)>=20:
            break
        name = eco+"-"+family(source).split("/")[-1].replace("_","-")
        engine = "cyclonedx-npm" if eco=="npm" else ("syft" if eco in ("python","rust") and len(accepted)<10 else "trivy")
        row = dict(id=name,source=source,ecosystem=eco,generator=engine)
        try:
            require(family(source) not in names and all(r["id"]!=name for r in accepted), "Earlier project or duplicate")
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
            proc=generate(root,tool,eco,engine,args,dest,loc)
            if proc.returncode:
                (root/(name+".log")).write_bytes(proc.stderr)
                raise ValueError("Inventory generation failed")
            doc=json.loads(dest.read_bytes())
            require(doc["specVersion"]=="1.6" and validator.is_valid(doc),"Schema")
            graph=Inventory(dest)
            require(graph.root and graph.root.get("bom-ref") in graph.ids and len(graph.nodes)==len(doc.get("components",[]))+1
                    and not doc.get("services") and not graph.dangling and len(graph.ids)==len(graph.nodes)
                    and not any(x.get("provides") for x in doc.get("dependencies",[])), "Graph structure")
            require(len(graph.nodes)<=900 and len(graph.references)>=2, "Size or edge count")
            reachable=graph.paths(graph.root["bom-ref"],set())
            counts=Counter(graph.labels.values())
            require(engine=="syft" or any(counts[k]==1 for k in reachable),"No unique reachable versioned URL")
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
    require(sha(HERE/"phase13-plan.md")==PLAN,"Protocol hash")
    require(sha(tool)=="e9f115fe62504938cabe510c16f2a0b0e960460213c23f06cddbae9ef9afeeaf","Trivy hash")
    require(sha(root/"tools/syft.exe")=="6366744e9178dfdd1be0509e847f8823c08643d12f01add9ecbef005612ed2ff","Syft hash")
    (root/"cache").mkdir(exist_ok=True,parents=True)
    old=json.loads((HERE/"sources.json").read_bytes())
    for entry in old:
        if not entry["id"].endswith(".schema"): continue
        dest=root/(entry["id"]+".json")
        if not dest.exists():dest.write_bytes(urlopen(entry["url"],timeout=60).read())
        require(sha(dest)==entry["sha256"],"Schema changed")
    with ThreadPoolExecutor(5) as pool:
        groups=list(pool.map(lambda eco:screen(root,tool,eco,schema_checker(root)), POOL))
    require(all(len(g)==20 for g in groups),"Need additional inputs")
    rows=sum(groups,[])
    for f in ("id","hash","source"):
        require(len({r[f] for r in rows})==100,"Repeated "+f)
    fp=sum((r["fingerprints"] for r in rows),[])
    require(len(fp)==len(set(fp)),"Shared input files")
    pairs = []
    groups = {k:list(g) for k,g in zip(POOL,groups)}
    # Spread the two disconnected Syft groups across the four partner groups.
    for k in ("python","rust"):
        g = groups[k]
        groups[k] = [x for pair in zip(g[:10],g[10:]) for x in pair]
    for i,(a,b) in enumerate(combinations(groups,2)):
        for j in range(5):
            x=groups[a].pop(0)
            pos=next(k for k,r in enumerate(groups[b]) if x["reachable"] or r["reachable"])
            y=groups[b].pop(pos)
            if not x["reachable"] or (y["reachable"] and (i+j)%2):
                x,y=y,x
            pairs.append([x["id"],y["id"]])
    write(root/"cohort.json",dict(protocol=PLAN,freeze=sha(HERE/"phase13-freeze.json"),pool=sha(HERE/"phase13-pool.json"),
          trivy=sha(tool),syft=sha(root/"tools/syft.exe"),
          npm_lock=sha(root/"tools/package-lock.json"),inputs=rows,pairs=pairs,
          exclusions=[r for e in POOL for r in json.loads((root/(e+".json")).read_bytes()) if r["status"]!="eligible"]))


if __name__=="__main__":
    main()
