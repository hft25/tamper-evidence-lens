import unittest

from evchain import records as rec


class KeyGrammarTest(unittest.TestCase):
    def test_round_trip_keys(self):
        self.assertEqual(rec.start_key("E"), "E/start")
        self.assertEqual(rec.eval_closing_key("E"), "E/closing")
        self.assertEqual(rec.sample_key_part("s1", 1), "s1.1")
        self.assertEqual(rec.record_key("E", "s1.1", 1, 3), "E/s1.1/1/3")
        self.assertEqual(rec.closing_key("E", "s1.1", 1), "E/s1.1/1/closing")

    def test_sample_part_quotes_slash(self):
        self.assertEqual(rec.sample_key_part("a/b", 2), "a%2Fb.2")
        self.assertEqual(len(rec.sample_key_part("a/b", 2).split("/")), 1)

    def test_record_kind(self):
        cases = {
            "E/start": "start",
            "E/closing": "eval_closing",
            "E/s1.1/1/1": "sample",
            "E/s1.1/10/closing": "sample_closing",
            "E/misc/thing": None,
            "E/s1.1/one/1": None,
            "E": None,
            "E/s1.1/1/0": "sample",
        }
        for key, expected in cases.items():
            with self.subTest(key=key):
                self.assertEqual(rec.record_kind(key), expected)

    def test_canonical_member(self):
        self.assertEqual(rec.canonical_member("s1", 2), "samples/s1_epoch_2.json")
        self.assertEqual(rec.canonical_member("a b", 1), "samples/a%20b_epoch_1.json")


class RecordsTest(unittest.TestCase):
    def test_sample_record_round_trip(self):
        ref = {"sample_id": "s1", "epoch": 1, "attempt": 1}
        row = {"event_id": "u1", "data": '{"event": "info"}'}
        record = rec.sample_record("E", "n", ref, 2, [row])
        body = rec.to_body(record)
        parsed = rec.parse_record("sample", "E/s1.1/1/2", body)
        self.assertEqual(parsed["seq"], 2)
        self.assertEqual(parsed["rows"]["events"], [row])
        self.assertEqual(parsed["rows"]["attachments"], [])

    def test_start_record_allows_no_prior(self):
        record = rec.start_record("E", "n")
        parsed = rec.parse_record("start", "E/start", rec.to_body(record))
        self.assertIsNone(parsed["prior_eval_id"])

    def test_garbage_is_unreadable(self):
        with self.assertRaises(rec.UnreadableRecord) as ctx:
            rec.parse_record("sample", "E/s1.1/1/1", b"{not json")
        self.assertNotIsInstance(ctx.exception, rec.NewerStoreVersion)

    def test_non_object_is_unreadable(self):
        with self.assertRaises(rec.UnreadableRecord):
            rec.parse_record("start", "E/start", b'[1, 2, 3]')

    def test_newer_version_is_flagged(self):
        body = b'{"version": 99, "type": "start", "eval_id": "E", "nonce": "n"}'
        with self.assertRaises(rec.NewerStoreVersion) as ctx:
            rec.parse_record("start", "E/start", body)
        self.assertIn("upgrade", str(ctx.exception))

    def test_wrong_type_and_missing_fields(self):
        bad_cases = [
            ("start", {"version": 1, "type": "sample", "eval_id": "E", "nonce": "n"}),
            ("start", {"version": 1, "type": "start", "eval_id": "E"}),
            ("sample", {"version": 1, "type": "sample", "eval_id": "E", "nonce": "n"}),
            (
                "sample_closing",
                {"version": 1, "type": "sample_closing", "eval_id": "E", "nonce": "n",
                 "sample": {"sample_id": "s", "epoch": 1, "attempt": 1}, "records": -1, "scores": {}},
            ),
            (
                "eval_closing",
                {"version": 1, "type": "eval_closing", "eval_id": "E", "nonce": "n",
                 "samples": [], "logged": "not-a-list"},
            ),
        ]
        import json

        for kind, record in bad_cases:
            with self.subTest(kind=kind, record=record):
                with self.assertRaises(rec.UnreadableRecord):
                    rec.parse_record(kind, f"E/k/{kind}", json.dumps(record).encode())

    def test_eval_id_must_be_string(self):
        import json

        record = {"version": 1, "type": "start", "eval_id": 7, "nonce": "n"}
        with self.assertRaises(rec.UnreadableRecord):
            rec.parse_record("start", "E/start", json.dumps(record).encode())


if __name__ == "__main__":
    unittest.main()
