"""Synthetic checks for the auditor only. Excluded from the external study."""
import json
from pathlib import Path
import tempfile
import unittest

from phase09_audit import Inventory, audit


def node(name, ref, library=False):
    n = {"type": "library" if library else "application", "name": name, "bom-ref": ref}
    if library:
        n["purl"] = "pkg:generic/" + name + "@1"
    return n


def doc(root, nodes, edges):
    return {"metadata": {"component": node(root, root)}, "components": nodes,
            "dependencies": [{"ref": u, "dependsOn": v} for u, v in edges.items()]}


class CheckAudit(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "doc.json"
        self.x, self.y = node("x", "x", True), node("y", "y", True)
        self.a = self.inv(doc("a", [self.x], {"a": ["x"]}))
        self.b = self.inv(doc("b", [self.y], {"b": ["y"]}))
        self.nodes = [node("a", "a"), node("b", "b"), self.x, self.y]

    def inv(self, value):
        self.path.write_text(json.dumps(value))
        return Inventory(self.path)

    def compare(self, graph, reports=()):
        return audit([self.a, self.b], self.inv(graph), reports)

    def test_other_root_is_a_boundary(self):
        graph = doc("all", self.nodes, {"a": ["b", "x"], "b": ["y"]})
        self.assertEqual(self.compare(graph)["paths"], [])

    def test_changed_paths_across_a_cycle(self):
        graph = doc("all", self.nodes, {"a": ["x"], "b": ["y"], "x": ["y"], "y": ["x"]})
        r = self.compare(graph)
        self.assertEqual((r["new_paths"], r["exact_paths"], r["direct_added"]), (2, 0, 2))

    def test_dangling_or_duplicate_references_withhold_comparison(self):
        for graph in [doc("all", self.nodes, {"a": ["absent"]}), doc("all", self.nodes + [self.x], {})]:
            self.assertEqual(self.compare(graph)["scope"], "broken_references")

    def test_removal_and_unsupported_root(self):
        graph = doc("all", self.nodes, {"a": ["x"]})
        self.assertEqual(self.compare(graph)["lost_paths"], 1)
        graph["components"].append(node("a", "different-id"))
        self.assertEqual(self.compare(graph)["scope"], "root_unresolved")

    def test_mistaken_witness_rejected(self):
        graph = doc("all", self.nodes, {"a": ["x", "y"], "b": ["y"]})
        end = dict(bom_ref="y", reference="/dependencies/0/dependsOn/1")
        claim = dict(code="SG008", module="source_a", after=[{"from": {"bom_ref": "a"}, "to": end}])
        self.assertEqual(self.compare(graph, [claim])["exact_paths"], 1)
        end["reference"] = "/dependencies/0/dependsOn/0"
        with self.assertRaises(ValueError):
            self.compare(graph, [claim])


if __name__ == "__main__":
    unittest.main()
