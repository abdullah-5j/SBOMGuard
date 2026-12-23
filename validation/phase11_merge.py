"""Run the original seven real merger modes. No verifier access."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
from mergers import MODES, run
from phase09_run import HERE, sha, write, require


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("workspace",type=Path)
    ap.add_argument("--jobs",type=int,default=4)
    ap.add_argument("--new",action="store_true",help="Use a newly collected cohort instead of frozen hashes")
    args=ap.parse_args()
    root=args.workspace.resolve()
    manifest=root/"cohort.json"
    if not args.new:
        require(sha(manifest)==sha(HERE/"phase11-sources.json"),"Cohort differs")
    plan=json.loads(manifest.read_bytes())
    require(sha(HERE/"phase11-plan.md")==plan["protocol"],"Protocol differs")
    for r in plan["inputs"]:
        require(sha(root/"cache"/(r["id"]+".json"))==r["hash"],"Source changed")
    binaries={k:str(Path(os.environ[v]).resolve(strict=True)) for k,v in
              zip(("cdx","asm","ev"), ("CDX","ASM_BIN","CDX_EV"))}
    earlier=json.loads((HERE/"phase09-results.json").read_bytes())
    hashes={k:sha(Path(path)) for k,path in binaries.items()}
    for k,path in binaries.items():
        version=subprocess.check_output([path,"version" if k=="asm" else "--version"],text=True)
        require(earlier["versions"][k] in version,"Wrong tool version")
    if not args.new:
        require(hashes==earlier["launchers"],"Different merger executable")
    folder=root/"runs"
    folder.mkdir(exist_ok=False)
    jobs=[(a,b,mode,folder,binaries,root/"cache") for l,r in plan["pairs"]
          for a,b in [(l,r),(r,l)] for mode in MODES]
    def launch(job):
        a,b,mode=job[:3]
        try:
            row=run(job)
        except subprocess.TimeoutExpired:
            row=dict(left=a,right=b,mode=mode,file=f"{a}_{b}_{mode}.json",merger_exit="timeout")
        path=folder/row["file"]
        row["sha256"]=sha(path) if path.exists() else None
        return row
    results=[]
    write(folder/"tools.json",dict(versions=earlier["versions"],launchers=hashes,cohort=sha(manifest)))
    with ThreadPoolExecutor(args.jobs) as pool:
        for row in pool.map(launch,jobs):
            results.append(row)
            if len(results)%14==0:
                write(folder/"runs.json",results)
                print(len(results),"attempts",sum(r["merger_exit"]!=0 for r in results),"failed",flush=True)
    for r in plan["inputs"]:
        require(sha(root/"cache"/(r["id"]+".json"))==r["hash"],"Source modified by merger")


if __name__=="__main__":
    main()
