"""Rebuild a sample's events from its stored records.

Rebuild rule (mirrors the sample buffer's ``latest_only`` query):

* rows are appended in record order (records sorted by ``seq``);
* the **latest** row for a logical event id wins (a streamed event is stored
  again at every boundary until it is complete);
* events come out ordered by **first appearance** of their logical event id.

On top of the events, this module keeps what the upstream checker throws away:
the ``seq`` of the record that stored the winning version (:class:`RebuiltEvent`
carries ``seq``), which is what lets a later mismatch be attributed to a
specific store record.
"""

from __future__ import annotations

import json
from dataclasses import dataclass


@dataclass(frozen=True)
class RebuiltEvent:
    """One rebuilt event and the record that stored the version that won."""

    data: dict
    event_id: str
    seq: int


def rebuild_events(records: list[dict]) -> list[RebuiltEvent]:
    """Rebuild a sample's events from its sample records (sorted by seq)."""
    order: list[str] = []
    latest: dict[str, tuple[dict, int]] = {}
    for record in records:
        seq = record["seq"]
        for index, row in enumerate(record["rows"]["events"]):
            logical = row.get("event_id") or f"#{seq}:{index}"
            try:
                data = json.loads(row["data"])
            except Exception as ex:  # noqa: BLE001
                raise ValueError(f"row data is not JSON: {ex}") from ex
            if not isinstance(data, dict):
                raise ValueError("row data is not a JSON object")
            if logical not in latest:
                order.append(logical)
            latest[logical] = (data, seq)
    return [RebuiltEvent(latest[lid][0], lid, latest[lid][1]) for lid in order]


def event_version_problems(records: list[dict]) -> list[tuple[int, str, str | None, int]]:
    """Rows that re-version an event already stored complete (``late_event_version``).

    An honest run never adds a row for an event id that an earlier record
    already stored with ``pending`` falsy: once complete, an event is final.

    Returns ``(record_seq, event_id, event_name, first_complete_seq)`` tuples.
    """
    stored_complete: dict[str, int] = {}
    problems: list[tuple[int, str, str | None, int]] = []
    for record in records:
        completed_here: dict[str, int] = {}
        for row in record["rows"]["events"]:
            event = json.loads(row["data"])
            if row.get("event_id") in stored_complete:
                problems.append(
                    (
                        record["seq"],
                        row.get("event_id"),
                        event.get("event"),
                        stored_complete[row["event_id"]],
                    )
                )
            if not event.get("pending"):
                completed_here.setdefault(row.get("event_id"), record["seq"])
        # the earlier complete record keeps its seq on a tie
        stored_complete = {**completed_here, **stored_complete}
    return problems
