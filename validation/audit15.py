"""Offline public count audit. No raw SBOMs or third-party dependencies required."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(name):
    return json.loads((HERE / ("phase15-"+name+".json")).read_bytes())


def require(ok, field):
    if not ok:
        raise ValueError("Audit failed at " + field)


def check():
    lock = load("lock")
    for k, h in lock.items():
        require(sha256((HERE/k).read_bytes()).hexdigest() == h, k)
    labels, sources, summary = load("labels"), load("sources"), load("results")
    require(labels["cohort"] == lock["phase15-sources.json"] and
            sources["protocol"] == lock["phase15-plan.md"] and sources["pool"] == lock["phase15-pool.json"], "inputs")
    require(load("freeze")["binary"] == json.loads((HERE/"phase14-candidate.json").read_bytes())["binary"], "RC7")
    inputs = {r["id"]:r for r in sources["inputs"]}
    require(len(inputs) == len({r["source"].split("@")[0].lower() for r in inputs.values()})
            == len({r["hash"] for r in inputs.values()}) == 150, "project count")
    require(len({h for r in inputs.values() for h in r["fingerprints"]}) == 300, "manifest duplicates")
    require(Counter(r["ecosystem"] for r in inputs.values()) ==
            dict(go=40, rust=40, python=40, npm=30), "ecosystems")
    cases = load("cases")
    truth = {r["file"]:r for r in labels["cases"]}
    require(len(cases) == len(truth) == len({r["file"] for r in cases}) ==
            len({r["sha256"] for r in truth.values()}) == 2600, "case count")
    require(sum(bool(r["truth"]) for r in truth.values()) == 2000, "interventions")
    expected = Counter(clean=1, wrapper=1, duplicate=1, gain=3, combined=3, loss=2, removal=2)
    pairs, use = set(), Counter()
    for number in range(200):
        subset = [r for r in truth.values() if r["pair"]==number]
        require(Counter(r["mode"] for r in subset)==expected, "balance")
        pair = {tuple(sorted([r["left"],r["right"]])) for r in subset}
        require(len(pair)==1 and not pair.intersection(pairs), "pair reuse")
        a,b = next(iter(pair))
        require(inputs[a]["ecosystem"]!=inputs[b]["ecosystem"], "ecosystem pair")
        use.update([a,b])
        pairs.update(pair)
    require(set(use)==set(inputs) and Counter(use.values())=={2:50,3:100}, "project reuse")
    for r in cases:
        name = r["file"]
        origin = truth[name]
        require(all(r[k]==origin[k] for k in ("mode","pair")), name)
        if r["scope"]=="error":
            require(r["missed"] == len(origin["truth"]), name)
            continue
        require(r["scope"]=="scored" and r["valid"] and
                all(r[k]==origin[k] for k in ("left","right")) and
                r["tp"] + r["fn"] == len(origin["truth"]) and r["actual"] == bool(origin["truth"])
                and r["assignments"] <= r["occurrences"] and len(r["wrong"]) <= r["assignments"]
                and r["gain_expected"] == sum(e[1]=="SG008" for e in origin["truth"]), name)
    def recount(rows,d):
        good = [r for r in rows if r["scope"]=="scored"]
        require(d["attempted"] == len(rows) and d["scored"] == len(good), "scope")
        for k in ("tp","fp","fn"):
            require(d["events"][k] == sum(r[k] for r in good), k)
        for k in ["assignments","occurrences","root_checks","wrong_roots","unsupported","disputed_commits",
                  "disputed_wrong","gain_hits","gain_expected"]:
            require(d[k]==sum(r[k] for r in good), k)
        require(d["wrong"]==sum(len(r["wrong"]) for r in good) and
                d["invalid"]==sum(len(r["invalid"]) for r in good), "assignment or witness errors")
        for k in ["graph","assembly","strict","default"]:
            for name,flag in [("positive",True),("negative",False)]:
                require(d[k][name]==sum(r[k] for r in good if r["actual"]==flag), k)
        for k, actual, predicted in [("tp",True,True),("tn",False,False),("fp",False,True),("fn",True,False)]:
            require(d["outputs"][k] == sum(r["actual"]==actual and r["predicted"]==predicted for r in good), k)
        require(d["fully_detected"]==sum(r["tp"]>0 and r["fn"]==0 for r in good) and
                d["any_hit"]==sum(r["tp"]>0 for r in good), "output coverage")
    recount(cases,summary["overall"])
    for field in ("mode","ecosystems","generators","isolated","enriched"):
        for name,d in summary[field].items():
            recount([r for r in cases if str(r.get(field))==name],d)
    return sources, cases, summary


if __name__ == "__main__":
    sources, cases, result = check()
    print("Audited",len(cases),"cases from",len(sources["inputs"]),"projects")
    print(result["overall"]["events"])
    print("Wrong placements", result["overall"]["wrong"])
