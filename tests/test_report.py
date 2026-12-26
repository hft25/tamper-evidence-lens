import unittest

from evchain.adversary import edit_model_output, run_matrix
from evchain.checker import check
from evchain.report import display_width, format_matrix, format_report, pad, render_table
from evchain.scenario import honest_world


class WidthTest(unittest.TestCase):
    def test_display_width(self):
        self.assertEqual(display_width("abc"), 3)
        self.assertEqual(display_width("中文"), 4)
        self.assertEqual(display_width("a中"), 3)
        self.assertEqual(display_width("（无）"), 6)

    def test_pad_aligns_by_display_width(self):
        self.assertEqual(display_width(pad("中", 6)), 6)
        self.assertTrue(pad("中", 6, "right").endswith("中"))
        self.assertEqual(display_width(pad("x", 5, "center")), 5)


class TableTest(unittest.TestCase):
    def test_columns_line_up_for_mixed_cjk_rows(self):
        table = render_table(
            ["ID", "场景", "结果"],
            [["T01", "改 completion 字段", "PASS"], ["H0", "诚实运行", "PASS"]],
        )
        lines = table.splitlines()
        widths = {display_width(line) for line in lines}
        self.assertEqual(len(widths), 1)
        # column 1 is 3 wide + 2 spaces separator: column 2 starts at offset 5
        # on every line, and the cells of column 1 end there
        for line in lines:
            self.assertEqual(line[5:6] != " ", True, line)
        self.assertEqual([line[:5].rstrip() for line in lines], ["ID", "---", "T01", "H0"])

    def test_right_alignment(self):
        table = render_table(["n"], [["1"], ["100"]], ["right"])
        lines = table.splitlines()[2:]
        self.assertEqual({line.rstrip() for line in lines}, {"  1", "100"})


class ReportTextTest(unittest.TestCase):
    def test_clean_report(self):
        world = honest_world()
        text = format_report(check(world.store, world.files))
        self.assertIn("findings: 0", text)
        self.assertIn("verdict: no evidence of tampering (exit 0)", text)

    def test_tampered_report_shows_pointer_origin_and_diff(self):
        world, _ = edit_model_output()
        text = format_report(check(world.store, world.files))
        self.assertIn("[event_mismatch]", text)
        self.assertIn("pointer: /events/1/output/completion", text)
        self.assertIn("origin: record seq=", text)
        self.assertIn("diff (store -> .eval):", text)
        self.assertIn("exit 1", text)

    def test_matrix_text_summarises_pass_rate(self):
        text = format_matrix(run_matrix())
        self.assertIn("matrix: 27/27 PASS", text)
        self.assertIn("8/8 exact", text)
        self.assertIn("design boundary: B0", text)
        self.assertNotIn("\nFAIL ", text)


if __name__ == "__main__":
    unittest.main()
