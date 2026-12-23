"""Phase 15 report compatibility adapter. Keep the locked scorer unchanged.

The RC7 wire format stores selected as a merged occurrence pointer. Phase 11's
placement check expects the corresponding candidate object. Resolve exactly one
candidate before both the placement and duplicate-control checks. Do not consult
the expected placement, labels or outcome when resolving a selection.
"""
import phase15_score as original
from phase09_run import require
from phase11_score import score as score_objects


def resolve(report):
    count = 0
    for mapping in report["mappings"]:
        pointer = mapping.get("selected")
        if isinstance(pointer, str):
            matches = [c for c in mapping["candidates"]
                       if c["document"] == "merged" and c["pointer"] == pointer]
            require(len(matches) == 1, "Selected pointer did not resolve uniquely")
            mapping["selected"] = matches[0]
            count += 1
    return count


def score(row, record, src, merged, urls):
    count = resolve(record["report"])
    result = score_objects(row, record, src, merged, urls)
    result["context_selections"] = count
    return result


# Install at module load so Windows process-pool workers use the same adapter.
original.score = score

if __name__ == "__main__":
    original.main()
