import json
import unittest

from evchain.rebuild import event_version_problems, rebuild_events
from evchain.scenario import make_spec


def rows_of(spec, seq):
    """The rows the spec's sample attempt wrote in record ``seq`` (1-based)."""
    return [{"event_id": "e1", "data": json.dumps(row, sort_keys=True)} for row in spec.batches[seq - 1]]


class RebuildTest(unittest.TestCase):
    def setUp(self):
        self.spec = make_spec("s1")
        self.records = [
            {"seq": seq, "rows": {"events": json.loads(json.dumps(batch))}}
            for seq, batch in enumerate(self.spec.batches, start=1)
        ]

    def test_latest_version_wins_and_first_appearance_orders(self):
        events = rebuild_events(self.records)
        self.assertEqual(len(events), 6)
        self.assertEqual([e.data["uuid"] for e in events], [ev["uuid"] for ev in self.spec.events])
        # the streamed model event at index 1 was stored pending in record 1 and
        # finalized in record 2: the winning version is the final one, origin seq 2
        self.assertNotIn("pending", events[1].data)
        self.assertEqual(events[1].data["uuid"], self.spec.events[1]["uuid"])
        self.assertEqual(events[1].seq, 2)
        self.assertEqual(events[0].seq, 1)
        self.assertEqual(events[2].seq, 2)
        self.assertEqual(events[5].seq, 4)

    def test_partial_version_is_replaced(self):
        first = json.loads(self.records[0]["rows"]["events"][1]["data"])
        self.assertTrue(first["pending"])
        self.assertEqual(first["output"]["completion"], "answer")
        events = rebuild_events(self.records)
        self.assertEqual(events[1].data["output"]["completion"], "answer for Q-s1-e1-a1")

    def test_empty(self):
        self.assertEqual(rebuild_events([]), [])

    def test_row_data_must_be_json_object(self):
        records = [{"seq": 1, "rows": {"events": [{"event_id": "x", "data": "no-json"}]}}]
        with self.assertRaises(ValueError):
            rebuild_events(records)
        records = [{"seq": 1, "rows": {"events": [{"event_id": "x", "data": "[1]"}]}}]
        with self.assertRaises(ValueError):
            rebuild_events(records)

    def test_row_without_event_id_gets_positional_logical_id(self):
        records = [
            {"seq": 1, "rows": {"events": [{"event_id": "", "data": '{"a": 1}'}, {"event_id": "k", "data": '{"b": 2}'}]}},
            {"seq": 2, "rows": {"events": [{"event_id": "k", "data": '{"b": 3}'}]}},
        ]
        events = rebuild_events(records)
        self.assertEqual([e.data for e in events], [{"a": 1}, {"b": 3}])
        self.assertEqual([e.seq for e in events], [1, 2])


class LateVersionTest(unittest.TestCase):
    def setUp(self):
        self.spec = make_spec("s1")
        self.records = [
            {"seq": seq, "rows": {"events": json.loads(json.dumps(batch))}}
            for seq, batch in enumerate(self.spec.batches, start=1)
        ]

    def test_honest_flow_has_no_problem(self):
        self.assertEqual(event_version_problems(self.records), [])

    def test_extra_version_after_complete_is_reported(self):
        first = self.spec.events[0]
        self.records[3]["rows"]["events"].append(
            {"event_id": first["uuid"], "data": json.dumps(first, sort_keys=True)}
        )
        problems = event_version_problems(self.records)
        self.assertEqual(len(problems), 1)
        seq, event_id, event_name, first_seq = problems[0]
        self.assertEqual((seq, event_id, event_name, first_seq), (4, first["uuid"], "sample", 1))

    def test_pending_event_updated_later_is_fine(self):
        # the model event has a pending version in record 1 and its final in 2
        self.assertEqual([e for e in event_version_problems(self.records)], [])

    def test_earliest_complete_seq_is_kept_on_tie(self):
        first = self.spec.events[0]
        for seq in (2, 3):
            self.records[seq - 1]["rows"]["events"].append(
                {"event_id": first["uuid"], "data": json.dumps(first, sort_keys=True)}
            )
        problems = event_version_problems(self.records)
        self.assertEqual([p[0] for p in problems], [2, 3])
        self.assertEqual([p[3] for p in problems], [1, 1])


if __name__ == "__main__":
    unittest.main()
