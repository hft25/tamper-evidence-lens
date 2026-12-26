import unittest

from evchain.compare import (
    MAX_DIFF_LINE_CHARS,
    MAX_DIFF_LINES,
    compare_events,
    escape_pointer_token,
    event_diff,
    first_difference,
    json_equal,
)
from evchain.rebuild import RebuiltEvent


def ev(data, seq=1, event_id="u"):
    return RebuiltEvent(data, event_id, seq)


class JsonEqualTest(unittest.TestCase):
    def test_nan_equals_nan_and_bools_are_not_ints(self):
        self.assertTrue(json_equal(float("nan"), float("nan")))
        self.assertFalse(json_equal(1, True))
        self.assertFalse(json_equal(0, False))
        self.assertTrue(json_equal(True, True))

    def test_int_and_float_differ_as_json_text(self):
        self.assertFalse(json_equal(1, 1.0))
        self.assertTrue(json_equal({"a": 1, "b": 2}, {"b": 2, "a": 1}))
        self.assertTrue(json_equal([1, 2], [1, 2]))
        self.assertFalse(json_equal({"a": 1}, {"a": 1, "b": None}))


class PointerTest(unittest.TestCase):
    def test_nested_object(self):
        found = first_difference({"output": {"completion": "a", "usage": {}}}, {"output": {"completion": "b", "usage": {}}})
        self.assertEqual(found.pointer, "/output/completion")
        self.assertEqual(found.kind, "value")
        self.assertEqual((found.stored, found.logged), ("a", "b"))

    def test_list_index(self):
        found = first_difference({"request": {"input": [{"content": "a"}]}}, {"request": {"input": [{"content": "b"}]}})
        self.assertEqual(found.pointer, "/request/input/0/content")

    def test_missing_sides(self):
        self.assertEqual(first_difference({"a": 1, "x": 2}, {"a": 1}).kind, "missing_in_log")
        self.assertEqual(first_difference({"a": 1}, {"a": 1, "x": 2}).kind, "missing_in_store")

    def test_list_length(self):
        found = first_difference({"xs": [1, 2]}, {"xs": [1, 2, 3]})
        self.assertEqual((found.pointer, found.kind), ("/xs/2", "length"))
        self.assertEqual((found.stored, found.logged), (2, 3))

    def test_pointer_escaping(self):
        self.assertEqual(escape_pointer_token("a/b~c"), "a~1b~0c")
        found = first_difference({"a/b": {"c~d": 1}}, {"a/b": {"c~d": 2}})
        self.assertEqual(found.pointer, "/a~1b/c~0d")

    def test_equal_is_none(self):
        self.assertIsNone(first_difference({"a": [1, {"b": 2}]}, {"a": [1, {"b": 2}]}))


class CompareEventsTest(unittest.TestCase):
    def test_equal_returns_none(self):
        stored = [ev({"event": "info", "uuid": "u1", "data": {"k": 1}})]
        self.assertIsNone(compare_events(stored, [{"event": "info", "uuid": "u1", "data": {"k": 1}}]))

    def test_pointer_and_origin(self):
        stored = [
            ev({"event": "sample", "uuid": "u1"}),
            ev({"event": "info", "uuid": "u2", "data": {"k": 1}}, seq=7, event_id="u2"),
        ]
        logged = [
            {"event": "sample", "uuid": "u1"},
            {"event": "info", "uuid": "u2", "data": {"k": 2}},
        ]
        mismatch = compare_events(stored, logged)
        assert mismatch is not None
        self.assertEqual(mismatch.index, 1)
        self.assertEqual(mismatch.pointer, "/events/1/data/k")
        self.assertEqual(mismatch.origin_seq, 7)
        self.assertIn("store has 1, .eval has 2", mismatch.message)
        self.assertIn("--- store", mismatch.diff)

    def test_missing_field_message(self):
        stored = [ev({"event": "info", "uuid": "u1", "extra": True})]
        mismatch = compare_events(stored, [{"event": "info", "uuid": "u1"}])
        assert mismatch is not None
        self.assertEqual(mismatch.kind, "missing_in_log")
        self.assertEqual(mismatch.pointer, "/events/0/extra")
        self.assertIn("the .eval does not", mismatch.message)

    def test_logged_shorter(self):
        stored = [ev({"event": "a"}), ev({"event": "b"}, seq=2)]
        mismatch = compare_events(stored, [{"event": "a"}])
        assert mismatch is not None
        self.assertEqual((mismatch.kind, mismatch.pointer), ("length", "/events/1"))
        # the record that holds the first event the log does not account for
        self.assertEqual(mismatch.origin_seq, 2)
        self.assertIn(".eval has 1 events, the store has 2", mismatch.message)

    def test_logged_longer(self):
        stored = [ev({"event": "a"})]
        mismatch = compare_events(stored, [{"event": "a"}, {"event": "forged"}])
        assert mismatch is not None
        self.assertEqual(mismatch.pointer, "/events/1")
        self.assertIn("more", mismatch.message)


class DiffBoundsTest(unittest.TestCase):
    def test_large_event_diff_is_bounded(self):
        stored = {"event": "tool", "rows": ["a" * 300] * 400}
        logged = {"event": "tool", "rows": ["b" * 300] * 400}
        diff = event_diff(stored, logged)
        lines = diff.splitlines()
        self.assertTrue(any("more lines" in line for line in lines))
        self.assertLessEqual(len(lines), MAX_DIFF_LINES + 1)
        long_lines = [line for line in lines if "more characters" in line]
        self.assertTrue(long_lines)
        for line in long_lines:
            self.assertTrue(line.startswith(line[:MAX_DIFF_LINE_CHARS]))
            self.assertLessEqual(len(line), MAX_DIFF_LINE_CHARS + 40)


if __name__ == "__main__":
    unittest.main()
