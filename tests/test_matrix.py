import unittest

from evchain.adversary import CASES, run_matrix


class TamperMatrixTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = run_matrix()
        cls.by_id = {r.case.id: r for r in cls.results}

    def test_case_ids_are_unique(self):
        ids = [c.id for c in CASES]
        self.assertEqual(len(ids), len(set(ids)))

    def test_every_case_passes_its_expectation(self):
        failures = [f"{r.case.id}: {r.detail}" for r in self.results if not r.passed]
        self.assertEqual(failures, [])

    def test_matrix_covers_every_attack_surface(self):
        self.assertEqual(len(self.results), 27)
        surfaces = {r.case.surface for r in self.results}
        for needed in (".eval·事件内容", ".eval·样本集", "store·结构", "store·版本", "store·记录内容", "retry·复用样本"):
            self.assertIn(needed, surfaces)

    def test_attribution_is_exact_for_every_row_that_demands_it(self):
        attributed = [r for r in self.results if r.located is not None]
        self.assertEqual(len(attributed), 8)
        self.assertTrue(all(r.located for r in attributed))

    def test_specific_attributions(self):
        self.assertEqual(self.by_id["T01"].kinds, ["event_mismatch"])
        self.assertTrue(self.by_id["T01"].located)
        self.assertTrue(self.by_id["T03"].located)  # list index path
        self.assertTrue(self.by_id["T16"].located)  # store-side rewrite
        self.assertTrue(self.by_id["T24"].located)  # reused sample -> original record seq
        self.assertEqual(self.by_id["T12"].kinds, ["event_mismatch", "record_count"])
        self.assertEqual(self.by_id["T10"].kinds, ["missing_sample", "unstored_sample"])

    def test_undetected_edits_are_the_documented_ones(self):
        no_findings = [r.case.id for r in self.results if not r.kinds]
        # honest runs, a pending-only store version nobody reads, a dropped eval
        # closing (inconclusive), and the scores blind spot
        self.assertEqual(no_findings, ["H0", "T04", "T14", "H1", "B0"])

    def test_blindspot_row_is_marked(self):
        blind = [r for r in self.results if r.case.surface == "design-boundary"]
        self.assertEqual([r.case.id for r in blind], ["B0"])
        self.assertEqual(blind[0].kinds, [])
        self.assertIsNone(blind[0].located)


if __name__ == "__main__":
    unittest.main()
