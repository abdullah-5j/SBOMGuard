"""Negative checks for the measurement harness. No SBOMGuard invocation."""
import copy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from phase09_audit import Inventory
from phase11_labels import closure
from phase11_score import metrics, validate_chain, score, placements


class Checks(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "test.json"
        self.doc = {"metadata":{"component":{"name":"a","type":"application","bom-ref":"a"}},
                    "components":[{"type":"library","name":"b","bom-ref":"b","purl":"pkg:npm/b@1"}],
                    "dependencies":[{"ref":"a","dependsOn":["b"]},{"ref":"b","dependsOn":["a"]}]}
        self.path.write_text(json.dumps(self.doc))
        self.graph = Inventory(self.path)
        self.link = dict(document="merged", relation="dependsOn", **{
            "from":dict(name="a", bom_ref="a", definition="/metadata/component",
                        reference="/dependencies/0/ref"),
            "to":dict(name="b", bom_ref="b", definition="/components/0",
                      reference="/dependencies/0/dependsOn/0")})

    def test_boundary_and_cycle(self):
        self.assertEqual(closure(self.doc, self.graph, "a", None), {"pkg:npm/b@1"})
        self.assertEqual(closure(self.doc, self.graph, "a", "b"), set())

    def test_bad_evidence(self):
        def check(link, stop=None):
            return validate_chain([link], "merged", self.graph, self.doc, "a", stop)
        self.assertEqual(check(self.link), "pkg:npm/b@1")
        with self.assertRaises(ValueError):
            check(self.link, "b")
        for field, key, value in [("to","definition","/metadata/component"),
                                   ("to","bom_ref","a"), ("from","reference","/dependencies/1/ref"),
                                   ("from","name","b")]:
            link = copy.deepcopy(self.link)
            link[field][key] = value
            with self.assertRaises(ValueError):
                check(link)
        with self.assertRaises(ValueError):
            check(dict(self.link, document="source_a"))

    def test_score(self):
        f = dict(code="SG008", module="source_a", details=dict(to=dict(purl="pkg:npm/b@1")),
                 after=[self.link])
        record = dict(report=dict(findings=[f]), default=0, strict=1)
        row = dict(file="f", mode="m", left="a", right="b", scope="scored",
                   merger_exit=0, roots=["a","other"], truth=[])
        def run():
            return score(row, record, [(self.graph, self.doc)]*2, self.path, ["pkg:npm/b@1"])
        self.assertEqual(run()["fp"], 1)
        row["truth"] = [["source_a", "SG008", 0]]
        self.assertEqual(run()["tp"], 1)
        self.link["document"] = "source_b"
        self.assertEqual((run()["fp"], run()["fn"]), (1, 1))
        record.update(report={}, default=2, strict=2)
        self.assertEqual(run()["fn"], 1)
        row["scope"] = "broken_references"
        self.assertNotIn("actual", run())

    def test_wrong_assignment(self):
        m = dict(status="exact", sources=[dict(document="source_a", pointer="/metadata/component", bom_ref="a")],
                 selected=None, candidates=[dict(document="merged", pointer="/components/0", bom_ref="b")])
        out = placements({}, dict(mappings=[m]), [self.graph]*3, [self.doc]*3)
        self.assertEqual((out["assignments"], len(out["wrong"])), (1, 1))

    def test_empty_denominators(self):
        for k in ("precision", "recall", "fpr"):
            self.assertIsNone(metrics(0, 0, 0, 0)[k])


if __name__ == "__main__":
    unittest.main()
