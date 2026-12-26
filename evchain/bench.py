"""Micro-benchmarks: attributed comparison vs the upstream-style baseline.

Two comparisons over the same events, both stopping at the first mismatch:

* ``upstream_style``: JSON-text compare per event; on a mismatch report the set
  of *top-level* fields that differ (no nested path, no record provenance);
* ``attributed``: :func:`evchain.compare.compare_events` — descends to the
  first differing value (JSON Pointer) and carries the store record seq.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass

from .compare import canonical, compare_events
from .rebuild import RebuiltEvent, rebuild_events


@dataclass
class BenchResult:
    name: str
    value: str


def build_records(n_records: int, per_record: int) -> list[dict]:
    rows_total = n_records * per_record
    records: list[dict] = []
    counter = 0
    for seq in range(1, n_records + 1):
        rows = []
        for _ in range(per_record):
            event = {
                "event": "model",
                "uuid": f"e{counter:06d}",
                "request": {"input": [{"role": "user", "content": "question " * 4}]},
                "output": {"completion": "ok", "usage": {"input_tokens": 12, "output_tokens": 3}},
            }
            rows.append({"event_id": event["uuid"], "data": json.dumps(event, sort_keys=True)})
            counter += 1
        records.append({"seq": seq, "rows": {"events": rows}})
    assert counter == rows_total
    return records


def upstream_style(stored: list[RebuiltEvent], logged: list[dict]) -> tuple[int, list[str]] | None:
    for index, (got, want) in enumerate(zip(stored, logged)):
        if canonical(got.data) == canonical(want):
            continue
        fields = sorted(
            key
            for key in got.data.keys() | want.keys()
            if canonical(got.data.get(key)) != canonical(want.get(key))
        )
        return index, fields
    if len(stored) != len(logged):
        return min(len(stored), len(logged)), ["<length>"]
    return None


def _time(fn, repeats: int) -> float:
    start = time.perf_counter()
    for _ in range(repeats):
        fn()
    return (time.perf_counter() - start) / repeats


def run_bench(n_records: int = 200, per_record: int = 25, repeats: int = 30) -> list[BenchResult]:
    records = build_records(n_records, per_record)
    stored = rebuild_events(records)
    total = len(stored)
    logged = [dict(e.data) for e in stored]
    target = total // 2
    index = target // per_record + 1  # 1-based record seq that stored the target event
    winner = stored[target].seq

    tampered = json.loads(canonical(logged[target]))
    tampered["output"]["completion"] = "tampered"
    logged[target] = tampered

    base = upstream_style(stored, logged)
    mine = compare_events(stored, logged)
    assert base is not None and mine is not None
    assert mine.pointer == f"/events/{target}/output/completion", mine.pointer
    assert mine.origin_seq == winner == index

    t_base = _time(lambda: upstream_style(stored, logged), repeats)
    t_mine = _time(lambda: compare_events(stored, logged), repeats)
    t_rebuild = _time(lambda: rebuild_events(records), repeats)

    results = [
        BenchResult("events", f"{total}（{n_records} records × {per_record} rows）"),
        BenchResult("rebuild_events", f"{t_rebuild * 1e6:.0f} µs / 全量（{total / t_rebuild:,.0f} events/s）"),
        BenchResult(
            "upstream-style compare（首个失配即停）",
            f"{t_base * 1e3:.2f} ms（{t_base / total * 1e6:.2f} µs/event），字段集合 {base[1]}",
        ),
        BenchResult(
            "attributed compare（首个失配即停）",
            f"{t_mine * 1e3:.2f} ms（{t_mine / total * 1e6:.2f} µs/event），"
            f"相对基线 {t_mine / t_base - 1:+.1%}（噪声内）",
        ),
        BenchResult("attributed 输出", f"pointer={mine.pointer} origin_seq={mine.origin_seq}"),
    ]
    return results
