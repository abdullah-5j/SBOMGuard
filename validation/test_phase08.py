"""Negative controls for the Phase 08 scorer. No documents or executables needed."""
import copy
import unittest
from unittest.mock import patch

from phase08 import evidence, score

TRUTH = {("source_a", "/components/0"): ("/components/1", "m1"),
         ("source_a", "/components/1"): ("/components/0", "m0"),
         ("source_b", "/components/0"): ("/components/2", "m2")}
EDIT = dict(case="twin", declaration="/dependencies/2", index=1, old_from="a", old_to="b",
            from_pointer="/components/0", to_pointer="/components/1", new_from="m1",
            new_to="m2", new_pointer="/components/2")


def link(role, start, end, a, b):
    return {"document": role, "relation": "dependsOn",
            "from": dict(reference="/dependencies/2/ref", definition=f"/components/{a}", bom_ref=start),
            "to": dict(reference="/dependencies/2/dependsOn/1", definition=f"/components/{b}", bom_ref=end)}


def redirect():
    return dict(code="SG005", before=[link("source_a", "a", "b", 0, 1)],
                after=[link("merged", "m1", "m2", 1, 2)])


def report():
    mappings = []
    for (role, pointer), (out, ref) in TRUTH.items():
        mappings.append(dict(status="exact", sources=[dict(document=role, pointer=pointer)],
                             candidates=[dict(pointer=out, bom_ref=ref)]))
    return dict(exit_code=1, report_version=3, verdict="Inconsistent", findings=[redirect()],
                coverage=dict(checked=2, total=2, status="complete"), skipped_links=[], mappings=mappings)


def run(r):
    with patch("phase08.invoke", return_value=(1, r, "")):
        return score(None, [], TRUTH, "/components/1", EDIT)


class Scoring(unittest.TestCase):
    def test_wrong_id_pointer_or_role_invalidates_redirect(self):
        self.assertTrue(evidence(redirect(), EDIT, TRUTH))
        for side in ("before", "after"):
            for end in ("from", "to"):
                for key in ("definition", "reference", "bom_ref"):
                    f = redirect()
                    f[side][0][end][key] = "incorrect"
                    self.assertFalse(evidence(f, EDIT, TRUTH))
            f = redirect()
            f[side][0]["document"] = "source_b"
            self.assertFalse(evidence(f, EDIT, TRUTH))

    def test_an_added_edge_is_insufficient(self):
        r = report()
        r["findings"][0]["code"] = "SG006"
        result = run(r)
        self.assertFalse(result["exact"])
        self.assertEqual(result["other_hard"], 1)

    def test_incorrect_placement_caught_even_on_a_hit(self):
        r = report()
        self.assertFalse(run(r)["wrong"])
        m = r["mappings"][1]
        m["candidates"][0]["bom_ref"] = "incorrect"
        self.assertTrue(run(r)["wrong"])
        m.update(status="contextual", selected="/components/2")
        m["candidates"].append(copy.deepcopy(r["mappings"][2]["candidates"][0]))
        self.assertTrue(run(r)["wrong"])

    def test_abstention_is_not_an_assignment(self):
        r = report()
        r["mappings"][1]["status"] = "ambiguous"
        s = run(r)
        self.assertEqual(s["assignments"], {"exact": 2})
        self.assertEqual(s["focus"], "ambiguous")

    def test_dangling_requires_the_actual_slot(self):
        edit = dict(EDIT, case="dangling", new_to="absent")
        f = dict(code="SG002", details=dict(id="absent", path="/dependencies/2/dependsOn/1"))
        self.assertTrue(evidence(f, edit, TRUTH))
        f["details"]["path"] = "/dependencies/2/dependsOn/0"
        self.assertFalse(evidence(f, edit, TRUTH))


if __name__ == "__main__":
    unittest.main()
