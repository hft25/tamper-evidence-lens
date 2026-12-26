import json
import unittest

from evchain.checker import check
from evchain.scenario import (
    DEFAULT_EVAL,
    RETRY_EVAL,
    EvalFile,
    LoggedSample,
    final_record_seq,
    honest_retry_world,
    honest_world,
)
from evchain.store import MemoryStore


def kinds(report):
    return sorted({f.kind for f in report.findings})


class HonestRunTest(unittest.TestCase):
    def test_clean_world(self):
        world = honest_world()
        report = check(world.store, world.files)
        self.assertEqual(report.findings, [])
        self.assertEqual(report.samples_compared, 2)
        self.assertEqual(report.exit_code, 0)
        self.assertFalse(report.tampering_evidence)
        self.assertEqual(report.evals, [DEFAULT_EVAL])
        self.assertEqual(report.verdict(), "no evidence of tampering")

    def test_store_settings_problem_is_a_finding(self):
        world = honest_world()
        world.store.append_only_ok = False
        report = check(world.store, world.files)
        self.assertEqual(kinds(report), ["settings"])
        self.assertEqual(report.exit_code, 1)

    def test_missing_eval_file(self):
        world = honest_world()
        world.files.clear()
        report = check(world.store, world.files)
        self.assertEqual(kinds(report), ["missing_eval_file"])

    def test_unstored_eval(self):
        world = honest_world()
        world.files["ghost-eval"] = EvalFile(
            "ghost-eval.eval",
            "ghost-eval",
            [LoggedSample("samples/s1_epoch_1.json", "s1", 1, [{"event": "info", "uuid": "u"}])],
        )
        report = check(world.store, world.files)
        self.assertEqual(kinds(report), ["unstored_eval"])
        self.assertEqual(report.evals, [DEFAULT_EVAL])


class FindingAttributionTest(unittest.TestCase):
    def test_event_mismatch_carries_pointer_and_origin(self):
        world = honest_world().copy()
        world.file().sample("s1").events[1]["output"]["completion"] = "final: 5"
        seq = final_record_seq(world, world.eval_id, "s1", 1)
        report = check(world.store, world.files)
        self.assertEqual(kinds(report), ["event_mismatch"])
        finding = report.findings[0]
        self.assertEqual(finding.eval_id, world.eval_id)
        self.assertEqual(finding.key, f"{world.eval_id}/s1.1/1")
        self.assertEqual(finding.pointer, "/events/1/output/completion")
        self.assertEqual(finding.origin_seq, seq)
        self.assertEqual(finding.origin_key, f"{world.eval_id}/s1.1/1/2")
        self.assertIn("--- store", finding.diff)
        self.assertEqual(report.exit_code, 1)

    def test_nonce_and_record_count_messages(self):
        world = honest_world().copy()
        key = f"{world.eval_id}/s2.1/1/closing"
        world.store.drop(key)
        report = check(world.store, world.files)
        self.assertEqual(kinds(report), ["unstored_sample"])

        world = honest_world().copy()
        record = json.loads(world.store.read(f"{world.eval_id}/s2.1/1/1", None))
        record["nonce"] = "f" * 64
        world.store.rewrite(
            f"{world.eval_id}/s2.1/1/1", json.dumps(record, sort_keys=True).encode()
        )
        report = check(world.store, world.files)
        self.assertEqual(kinds(report), ["nonce"])
        self.assertIn("differs from the start record", report.findings[0].message)

    def test_record_count_message(self):
        world = honest_world().copy()
        key = f"{world.eval_id}/s1.1/1/4"
        world.store.drop(key)
        report = check(world.store, world.files)
        self.assertIn("record_count", kinds(report))
        finding = next(f for f in report.findings if f.kind == "record_count")
        self.assertEqual(finding.message, "Closing record counts 4 records, store has [1, 2, 3].")

    def test_rescore_records_are_out_of_scope(self):
        world = honest_world()
        world.store.write("rescores/E1/R1/start", b"{}")
        report = check(world.store, world.files)
        self.assertEqual(kinds(report), ["unsupported_rescore"])
        self.assertIsNone(report.findings[0].eval_id)


class InconclusiveTest(unittest.TestCase):
    def test_missing_eval_closing_is_inconclusive_not_a_finding(self):
        world = honest_world().copy()
        world.store.drop(f"{world.eval_id}/closing")
        report = check(world.store, world.files)
        self.assertEqual(report.findings, [])
        self.assertEqual(report.exit_code, 0)
        self.assertEqual(report.inconclusive_evals, [world.eval_id])
        self.assertIn(world.eval_id, report.stopped)
        self.assertIn("inconclusive", report.verdict())

    def test_missing_sample_closing_marks_sample_inconclusive(self):
        world = honest_world().copy()
        world.store.drop(f"{world.eval_id}/s2.1/1/closing")
        report = check(world.store, world.files)
        self.assertIn(f"{world.eval_id}/s2.1", report.inconclusive_samples)
        self.assertIn(f"{world.eval_id}/s2.1/1", report.stopped)
        self.assertEqual(kinds(report), ["unstored_sample"])

    def test_stopped_sample_settled_by_retry_is_not_inconclusive(self):
        world = honest_retry_world()
        world.store.drop(f"{DEFAULT_EVAL}/s2.1/1/closing")
        report = check(world.store, world.files)
        self.assertNotIn(f"{DEFAULT_EVAL}/s2.1", report.inconclusive_samples)
        self.assertTrue(any(s.endswith("/s2.1/1") for s in report.stopped))
        # B's copy of s2 now walks the chain into a stopped attempt
        self.assertIn("stopped this sample", " ".join(f.message for f in report.findings))


class RetryChainTest(unittest.TestCase):
    def test_honest_retry_compares_reused_samples_against_the_prior_eval(self):
        world = honest_retry_world()
        report = check(world.store, world.files)
        self.assertEqual(report.findings, [])
        self.assertEqual(report.samples_compared, 4)  # A: 2, B: s1 + reused s2

    def test_retry_names_the_prior_eval_so_it_needs_no_file(self):
        world = honest_retry_world()
        world.files.pop(DEFAULT_EVAL)
        report = check(world.store, world.files)
        self.assertNotIn("missing_eval_file", kinds(report))

    def test_tampered_reused_sample_points_at_the_original_record(self):
        world = honest_retry_world()
        world.file(RETRY_EVAL).sample("s2").events[2]["result"] = "5"
        seq = final_record_seq(world, DEFAULT_EVAL, "s2", 2)
        report = check(world.store, world.files)
        self.assertEqual(kinds(report), ["event_mismatch"])
        finding = report.findings[0]
        self.assertEqual(finding.pointer, "/events/2/result")
        self.assertEqual(finding.origin_seq, seq)
        self.assertEqual(finding.origin_key, f"{DEFAULT_EVAL}/s2.1/1/{seq}")
        self.assertIn(f"reused from {DEFAULT_EVAL}/s2.1/1", finding.message)


if __name__ == "__main__":
    unittest.main()
