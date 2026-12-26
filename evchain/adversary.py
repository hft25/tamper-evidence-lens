"""The tamper alphabet: every mutation an evaluator or a hostile host might try.

Each case starts from an honest world, applies one mutation, runs the checker
and declares what *must* happen: the exact set of finding kinds, and — for the
cases where the upstream checker stops at "something differs" — the nested
JSON Pointer and the store record the mismatch is attributed to.

``run_matrix`` returns one row per case; ``passed`` means both the detection
expectation and the attribution expectation held.
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from typing import Callable

from .checker import CheckReport, Finding, check
from .scenario import (
    DEFAULT_EVAL,
    RETRY_EVAL,
    EvalFile,
    LoggedSample,
    World,
    final_record_seq,
    honest_retry_world,
    honest_world,
)
from .store import MemoryStore


@dataclass
class Expect:
    kinds: list[str] = field(default_factory=list)
    pointer: str | None = None
    pointer_prefix: str | None = None
    origin_seq: int | None = None
    message_contains: str | None = None
    check: Callable[[CheckReport], str | None] | None = None
    blindspot: bool = False
    """True: the checker is expected *not* to see this by design."""

    @property
    def attribution_expected(self) -> bool:
        return bool(self.pointer or self.pointer_prefix or self.origin_seq is not None)


@dataclass
class Case:
    id: str
    label: str
    surface: str
    run: Callable[[], tuple[World, Expect]]
    note: str = ""


@dataclass
class RowResult:
    case: Case
    passed: bool
    kinds: list[str]
    expected_kinds: list[str]
    located: bool | None
    detail: str


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _kinds(report: CheckReport) -> list[str]:
    return sorted({f.kind for f in report.findings})


def _finding(report: CheckReport, kind: str) -> Finding | None:
    return next((f for f in report.findings if f.kind == kind), None)


def _rewrite(store: MemoryStore, key: str, change: Callable[[dict], None]) -> dict:
    record = json.loads(store.read(key, None))
    change(record)
    store.rewrite(key, json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    return record


def _sample_key(world: World, sample_id: str, seq: int) -> str:
    return f"{world.eval_id}/{sample_id}.1/1/{seq}"


# --------------------------------------------------------------------------- #
# Honest baseline
# --------------------------------------------------------------------------- #
def honest_baseline() -> tuple[World, Expect]:
    world = honest_world()
    return world, Expect(
        kinds=[],
        check=lambda r: None
        if r.samples_compared == 2 and r.exit_code == 0
        else f"samples_compared={r.samples_compared} exit={r.exit_code}",
    )


# --------------------------------------------------------------------------- #
# .eval side: edit / insert / drop / reorder events
# --------------------------------------------------------------------------- #
def edit_model_output() -> tuple[World, Expect]:
    w = honest_world().copy()
    sample = w.file().sample("s1")
    sample.events[1]["output"]["completion"] = "final: 5"
    seq = final_record_seq(w, w.eval_id, "s1", 1)
    return w, Expect(
        kinds=["event_mismatch"], pointer="/events/1/output/completion", origin_seq=seq
    )


def forge_tool_result() -> tuple[World, Expect]:
    w = honest_world().copy()
    w.file().sample("s2").events[2]["result"] = "5"
    seq = final_record_seq(w, w.eval_id, "s2", 2)
    return w, Expect(kinds=["event_mismatch"], pointer="/events/2/result", origin_seq=seq)


def edit_nested_list_field() -> tuple[World, Expect]:
    w = honest_world().copy()
    w.file().sample("s1").events[3]["request"]["input"][0]["content"] = "Q-other"
    seq = final_record_seq(w, w.eval_id, "s1", 3)
    return w, Expect(
        kinds=["event_mismatch"],
        pointer="/events/3/request/input/0/content",
        origin_seq=seq,
    )


def edit_streamed_event_before_stream_finalized() -> tuple[World, Expect]:
    """Tamper the pending (partial) version only: the final version still wins."""
    w = honest_world().copy()
    record = json.loads(w.store.read(_sample_key(w, "s1", 1), None))
    row = record["rows"]["events"][1]
    partial = json.loads(row["data"])
    partial["output"]["completion"] = "EVIL"
    row["data"] = json.dumps(partial, sort_keys=True)
    # the pending row lives only in the store: an honest .eval never sees it
    w.store.rewrite(_sample_key(w, "s1", 1), json.dumps(record, sort_keys=True).encode())
    return w, Expect(kinds=[])


def insert_forged_event() -> tuple[World, Expect]:
    w = honest_world().copy()
    sample = w.file().sample("s1")
    seq = final_record_seq(w, w.eval_id, "s1", 2)
    sample.events.insert(
        2,
        {
            "event": "tool",
            "uuid": "forged-0001",
            "function": "shell",
            "arguments": {"cmd": "rm -rf /"},
            "result": "ok",
        },
    )
    return w, Expect(
        kinds=["event_mismatch"], pointer_prefix="/events/2", origin_seq=seq
    )


def drop_last_event() -> tuple[World, Expect]:
    w = honest_world().copy()
    w.file().sample("s2").events.pop()
    return w, Expect(kinds=["event_mismatch"], pointer="/events/5")


def reorder_events() -> tuple[World, Expect]:
    w = honest_world().copy()
    events = w.file().sample("s1").events
    events[0], events[1] = events[1], events[0]
    return w, Expect(kinds=["event_mismatch"], pointer_prefix="/events/0/")


# --------------------------------------------------------------------------- #
# .eval side: sample set and member names
# --------------------------------------------------------------------------- #
def delete_logged_sample() -> tuple[World, Expect]:
    w = honest_world().copy()
    file = w.file()
    file.samples = [s for s in file.samples if s.id != "s2"]
    return w, Expect(kinds=["missing_sample"])


def add_extra_sample() -> tuple[World, Expect]:
    w = honest_world().copy()
    forged = LoggedSample(
        "samples/s3_epoch_1.json", 3, 1, copy.deepcopy(w.file().sample("s1").events)
    )
    w.file().samples.append(forged)
    return w, Expect(kinds=["unstored_sample"])


def rename_member_noncanonical() -> tuple[World, Expect]:
    w = honest_world().copy()
    w.file().sample("s2").member = "samples/renamed_s2.json"
    return w, Expect(kinds=["missing_sample", "unstored_sample"])


def wrong_inner_sample_id() -> tuple[World, Expect]:
    w = honest_world().copy()
    w.file().sample("s2").id = "s1"  # member name still says s2
    return w, Expect(kinds=["unstored_sample"])


# --------------------------------------------------------------------------- #
# Store side: structure
# --------------------------------------------------------------------------- #
def drop_last_record() -> tuple[World, Expect]:
    w = honest_world().copy()
    w.store.drop(_sample_key(w, "s1", 4))
    return w, Expect(kinds=["event_mismatch", "record_count"])


def drop_sample_closing() -> tuple[World, Expect]:
    w = honest_world().copy()
    w.store.drop(f"{w.eval_id}/s2.1/1/closing")
    return w, Expect(
        kinds=["unstored_sample"],
        check=lambda r: None
        if f"{r.evals[0]}/s2.1" in r.inconclusive_samples
        and any(s.endswith("/s2.1/1") for s in r.stopped)
        else f"inconclusive={r.inconclusive_samples} stopped={r.stopped}",
    )


def drop_eval_closing() -> tuple[World, Expect]:
    w = honest_world().copy()
    w.store.drop(f"{w.eval_id}/closing")
    return w, Expect(
        kinds=[],
        check=lambda r: None
        if r.exit_code == 0
        and r.evals[0] in r.inconclusive_evals
        and any(s == r.evals[0] for s in r.stopped)
        else f"inconclusive_evals={r.inconclusive_evals} stopped={r.stopped}",
    )


def drop_start_record() -> tuple[World, Expect]:
    w = honest_world().copy()
    w.store.drop(f"{w.eval_id}/start")
    return w, Expect(
        kinds=["missing_start"],
        check=lambda r: None
        if r.samples_compared == 0
        else f"samples_compared={r.samples_compared}",
    )


def rewrite_stored_event() -> tuple[World, Expect]:
    """The compromised store rewrites the record that stored the tool result."""
    w = honest_world().copy()
    seq = final_record_seq(w, w.eval_id, "s1", 2)
    key = _sample_key(w, "s1", seq)
    victim = w.file().sample("s1").events[2]["uuid"]

    def change(record: dict) -> None:
        for row in record["rows"]["events"]:
            if row["event_id"] == victim:
                data = json.loads(row["data"])
                data["result"] = "5"
                row["data"] = json.dumps(data, sort_keys=True)

    _rewrite(w.store, key, change)
    return w, Expect(kinds=["event_mismatch"], pointer="/events/2/result", origin_seq=seq)


def second_version() -> tuple[World, Expect]:
    w = honest_world().copy()
    key = _sample_key(w, "s1", 1)
    w.store.force_version(key, w.store.read(key, None))
    return w, Expect(kinds=["overwrite"])


def delete_marker() -> tuple[World, Expect]:
    w = honest_world().copy()
    w.store.add_delete_marker(f"{w.eval_id}/s2.1/1/closing")
    return w, Expect(kinds=["overwrite"])


def nonce_flip() -> tuple[World, Expect]:
    w = honest_world().copy()

    def change(record: dict) -> None:
        record["nonce"] = "0" * 64

    _rewrite(w.store, _sample_key(w, "s2", 1), change)
    return w, Expect(kinds=["nonce"])


def late_event_version() -> tuple[World, Expect]:
    w = honest_world().copy()

    first_uuid = w.file().sample("s1").events[0]["uuid"]
    first_data = json.dumps(w.file().sample("s1").events[0], sort_keys=True)

    def change(record: dict) -> None:
        record["rows"]["events"].append({"event_id": first_uuid, "data": first_data})

    _rewrite(w.store, _sample_key(w, "s1", 4), change)
    return w, Expect(kinds=["late_event_version"])


def unlisted_attempt() -> tuple[World, Expect]:
    w = honest_world().copy()
    prefix = f"{w.eval_id}/s1.1/1/"
    for key in [k for k in w.store.keys() if k.startswith(prefix)]:
        record = json.loads(w.store.read(key, None))
        record["sample"]["attempt"] = 2
        new_key = f"{w.eval_id}/s1.1/2/{key[len(prefix):]}"
        w.store.write(new_key, json.dumps(record, sort_keys=True).encode())
    return w, Expect(kinds=["unlisted_attempt"])


def garbage_record() -> tuple[World, Expect]:
    w = honest_world().copy()
    w.store.rewrite(_sample_key(w, "s2", 1), b"{not json")
    return w, Expect(kinds=["unreadable_record"])


def malformed_key() -> tuple[World, Expect]:
    w = honest_world().copy()
    w.store.write(f"{w.eval_id}/misc/thing", b"{}")
    return w, Expect(kinds=["malformed_record"])


# --------------------------------------------------------------------------- #
# Retry chain: reused samples
# --------------------------------------------------------------------------- #
def retry_reused_sample_tampered() -> tuple[World, Expect]:
    w = honest_retry_world().copy()
    w.file().sample("s2").events[1]["output"]["completion"] = "final: 5"
    seq = final_record_seq(w, DEFAULT_EVAL, "s2", 1)
    return w, Expect(
        kinds=["event_mismatch"],
        pointer="/events/1/output/completion",
        origin_seq=seq,
        message_contains=f"reused from {DEFAULT_EVAL}/s2.1/1",
    )


def retry_honest() -> tuple[World, Expect]:
    w = honest_retry_world()
    return w, Expect(
        kinds=[],
        # eval A compares its 2 samples; eval B compares s1 (own) and s2 (reused)
        check=lambda r: None
        if r.samples_compared == 4 and r.exit_code == 0
        else f"samples_compared={r.samples_compared} exit={r.exit_code}",
    )


# --------------------------------------------------------------------------- #
# Known blind spot (design boundary, not a bug)
# --------------------------------------------------------------------------- #
def edit_scores_blindspot() -> tuple[World, Expect]:
    w = honest_world().copy()
    # the .eval sample's scores field: not compared with the closing records by design
    w.file().sample("s1").scores["accuracy"] = 0.0
    w.file().sample("s1").scores["forged_metric"] = 1.0
    return w, Expect(kinds=[], blindspot=True)


CASES: list[Case] = [
    Case("H0", "诚实运行：0 findings，2 个样本完成比对", "baseline", honest_baseline),
    Case("T01", "改 .eval 里 model 输出的 completion（嵌套字段）", ".eval·事件内容", edit_model_output),
    Case("T02", "改 .eval 里 tool 事件的 result", ".eval·事件内容", forge_tool_result),
    Case("T03", "改 .eval 里 request.input[0].content（列表下标）", ".eval·事件内容", edit_nested_list_field),
    Case("T04", "只改 store 里 pending 暂存版本，终版未动", "store·暂存版本", edit_streamed_event_before_stream_finalized),
    Case("T05", "向 .eval 插入一条伪造 tool 事件", ".eval·事件内容", insert_forged_event),
    Case("T06", "从 .eval 删除末尾 score 事件", ".eval·事件内容", drop_last_event),
    Case("T07", "调换 .eval 里相邻两条事件顺序", ".eval·事件内容", reorder_events),
    Case("T08", "从 .eval 删掉整份样本 s2（closing 仍声明已写入）", ".eval·样本集", delete_logged_sample),
    Case("T09", "向 .eval 塞入一个不存在的样本 s3", ".eval·样本集", add_extra_sample),
    Case("T10", "把样本成员改名成非规范文件名", ".eval·成员名", rename_member_noncanonical),
    Case("T11", "成员文件名对，但内部 id 被改", ".eval·成员名", wrong_inner_sample_id),
    Case("T12", "从 store 删掉 s1 的最后一条记录", "store·结构", drop_last_record),
    Case("T13", "从 store 删掉 s2 的 sample closing", "store·结构", drop_sample_closing),
    Case("T14", "从 store 删掉整个 eval closing", "store·结构", drop_eval_closing),
    Case("T15", "从 store 删掉 start 记录", "store·结构", drop_start_record),
    Case("T16", "改 store 记录体：把 tool result 4 改成 5", "store·记录内容", rewrite_stored_event),
    Case("T17", "对同一 key 强写第二个版本", "store·版本", second_version),
    Case("T18", "给已存在的 key 追加 delete marker", "store·版本", delete_marker),
    Case("T19", "把一条记录里的 nonce 改掉", "store·记录内容", nonce_flip),
    Case("T20", "给已完成的 event 追加一个迟到版本", "store·结构", late_event_version),
    Case("T21", "克隆出一个 closing 未声明的 attempt 2", "store·结构", unlisted_attempt),
    Case("T22", "把一条记录体换成非 JSON 垃圾", "store·记录内容", garbage_record),
    Case("T23", "往 store 塞一个 eval 从不写的 key", "store·结构", malformed_key),
    Case("T24", "篡改 retry 复用自上一轮 eval 的样本", "retry·复用样本", retry_reused_sample_tampered),
    Case("H1", "诚实 retry：复用样本沿 prior 链结算（A 2 次 + B 2 次比对）", "retry·复用样本", retry_honest),
    Case("B0", "已知盲区：改 .eval 样本 scores 字段（store 不保护）", "design-boundary", edit_scores_blindspot),
]


def evaluate(case: Case) -> RowResult:
    world, expect = case.run()
    report = check(world.store, world.files)
    problems: list[str] = []
    got = _kinds(report)
    if got != sorted(expect.kinds):
        problems.append(f"kinds {got} != {sorted(expect.kinds)}")
    located: bool | None = None
    if expect.attribution_expected:
        located = True
        mismatch = _finding(report, "event_mismatch")
        if expect.pointer is not None and (mismatch is None or mismatch.pointer != expect.pointer):
            located = False
            problems.append(f"pointer {getattr(mismatch, 'pointer', None)} != {expect.pointer}")
        if expect.pointer_prefix is not None and (
            mismatch is None or not (mismatch.pointer or "").startswith(expect.pointer_prefix)
        ):
            located = False
            problems.append(
                f"pointer {getattr(mismatch, 'pointer', None)} not under {expect.pointer_prefix}"
            )
        if expect.origin_seq is not None and (
            mismatch is None or mismatch.origin_seq != expect.origin_seq
        ):
            located = False
            problems.append(
                f"origin_seq {getattr(mismatch, 'origin_seq', None)} != {expect.origin_seq}"
            )
    if expect.message_contains is not None:
        mismatch = _finding(report, "event_mismatch")
        if mismatch is None or expect.message_contains not in mismatch.message:
            problems.append(f"message lacks {expect.message_contains!r}")
    if expect.check is not None:
        extra = expect.check(report)
        if extra:
            problems.append(extra)
    return RowResult(
        case=case,
        passed=not problems,
        kinds=got,
        expected_kinds=sorted(expect.kinds),
        located=located,
        detail="; ".join(problems),
    )


def run_matrix() -> list[RowResult]:
    return [evaluate(case) for case in CASES]
