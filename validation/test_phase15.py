"""Regression checks for contextual pointer decoding in the Phase 15 audit."""
import unittest
from phase15_rescore import resolve


class SelectionTests(unittest.TestCase):
    @staticmethod
    def report(candidates, selected="/components/4"):
        return {"mappings":[{"selected":selected,"candidates":candidates}]}

    def test_same_ref_in_different_document_cannot_win(self):
        candidate = {"pointer":"/components/4","document":"merged","bom_ref":"kept"}
        r = self.report([dict(candidate,document="source_a"),candidate,dict(candidate,pointer="/components/40")])
        self.assertEqual(resolve(r),1)
        self.assertIs(r["mappings"][0]["selected"],candidate)

    def test_missing_or_repeated_pointer_fails(self):
        c = {"pointer":"/components/4","document":"merged"}
        for candidates in ([],[c,c],[dict(c,document="source_b")]):
            with self.assertRaises(ValueError):
                resolve(self.report(candidates))

    def test_no_assignment_stays_empty(self):
        r = self.report([], None)
        self.assertEqual(resolve(r),0)
        self.assertIsNone(r["mappings"][0]["selected"])


if __name__=="__main__":
    unittest.main()
