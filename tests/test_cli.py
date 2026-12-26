import io
import unittest
from contextlib import redirect_stdout

from evchain.cli import main


def run(argv):
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        code = main(argv)
    return code, buffer.getvalue()


class CliTest(unittest.TestCase):
    def test_matrix_command(self):
        code, out = run(["matrix"])
        self.assertEqual(code, 0)
        self.assertIn("27/27 PASS", out)

    def test_demo_command_exits_one_because_second_scene_is_tampered(self):
        code, out = run(["demo"])
        self.assertEqual(code, 1)
        self.assertIn("no evidence of tampering (exit 0)", out)
        self.assertIn("evidence of tampering detected", out)
        self.assertIn("pointer: /events/1/output/completion", out)

    def test_bench_command(self):
        code, out = run(["bench", "--repeats", "2"])
        self.assertEqual(code, 0)
        self.assertIn("attributed compare", out)
        self.assertIn("/events/2500/output/completion", out)


if __name__ == "__main__":
    unittest.main()
