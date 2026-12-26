"""Compare the events a store rebuilds with the events an ``.eval`` log holds.

Two things this module produces that the upstream checker does not:

1. **A precise JSON Pointer to the first differing value.** The upstream
   comparison reports the set of *top-level* fields that differ (for example
   ``['output']``) plus a unified diff of the whole event. Here the descent
   continues into nested objects/lists and returns an RFC 6901 pointer such as
   ``/events/3/output/completion``, or a length marker when one side has extra
   elements at ``/events/5``.
2. **Record-level attribution.** Each rebuilt event remembers the ``seq`` of
   the store record that stored its winning version, so the first mismatch
   carries ``origin_seq``: the record a reader has to look at to see what the
   store actually said.

Comparison is JSON-text equality (``sort_keys=True``): ``NaN`` equals ``NaN``,
``1`` differs from ``true`` and from ``1.0``, dict key order is irrelevant.
"""

from __future__ import annotations

import difflib
import json
from dataclasses import dataclass
from typing import Any

from .rebuild import RebuiltEvent

MAX_DIFF_LINES = 30
"""Lines of unified diff kept for a mismatch, then a count of the rest."""

MAX_DIFF_LINE_CHARS = 160
"""Characters per diff line before it is cut."""

MAX_VALUE_CHARS = 90
"""Characters of a value quoted in a one-line message."""


def canonical(value: Any) -> str:
    """Canonical JSON text used for equality (NaN is 'NaN', 1 is not true)."""
    return json.dumps(value, sort_keys=True, ensure_ascii=False)


def json_equal(lhs: Any, rhs: Any) -> bool:
    if lhs is None or rhs is None or isinstance(lhs, bool) or isinstance(rhs, bool):
        # bool is an int subclass in Python: compare these as text so 1 != true
        return canonical(lhs) == canonical(rhs) and type(lhs) is type(rhs)
    return canonical(lhs) == canonical(rhs)


def escape_pointer_token(token: str) -> str:
    """RFC 6901 escaping: ``~`` -> ``~0``, ``/`` -> ``~1``."""
    return token.replace("~", "~0").replace("/", "~1")


@dataclass(frozen=True)
class ValueAt:
    """Where two JSON values first differ, below one event."""

    pointer: str
    """Relative JSON Pointer from the event object, e.g. ``/output/completion``."""
    kind: str
    """``value`` | ``missing_in_log`` | ``missing_in_store`` | ``length``."""
    stored: Any
    logged: Any


def _diff(stored: Any, logged: Any, path: str) -> ValueAt | None:
    if json_equal(stored, logged):
        return None
    if isinstance(stored, dict) and isinstance(logged, dict):
        for key in sorted(set(stored) | set(logged)):
            child = f"{path}/{escape_pointer_token(str(key))}"
            if key not in stored:
                return ValueAt(child, "missing_in_store", None, logged[key])
            if key not in logged:
                return ValueAt(child, "missing_in_log", stored[key], None)
            found = _diff(stored[key], logged[key], child)
            if found is not None:
                return found
    elif isinstance(stored, list) and isinstance(logged, list):
        shared = min(len(stored), len(logged))
        for index in range(shared):
            found = _diff(stored[index], logged[index], f"{path}/{index}")
            if found is not None:
                return found
        if len(stored) != len(logged):
            return ValueAt(f"{path}/{shared}", "length", len(stored), len(logged))
    return ValueAt(path, "value", stored, logged)


def first_difference(stored: Any, logged: Any) -> ValueAt | None:
    """The first place two event objects differ, with a nested JSON Pointer."""
    return _diff(stored, logged, "")


@dataclass(frozen=True)
class Mismatch:
    index: int
    pointer: str
    kind: str
    origin_seq: int | None
    message: str
    diff: str


def _short(value: Any, limit: int = MAX_VALUE_CHARS) -> str:
    text = json.dumps(value, ensure_ascii=False, default=str)
    if len(text) > limit:
        return f"{text[:limit]}… ({len(text) - limit} more chars)"
    return text


def _cut(line: str) -> str:
    rest = len(line) - MAX_DIFF_LINE_CHARS
    return line if rest <= 0 else f"{line[:MAX_DIFF_LINE_CHARS]}... ({rest} more characters)"


def event_diff(stored: dict, logged: dict) -> str:
    """Bounded unified diff of an event's JSON, from the store's version to the log's."""
    lines = list(
        difflib.unified_diff(
            json.dumps(stored, indent=2, sort_keys=True, ensure_ascii=False).splitlines(),
            json.dumps(logged, indent=2, sort_keys=True, ensure_ascii=False).splitlines(),
            "store",
            ".eval",
            n=2,
            lineterm="",
        )
    )
    rest = len(lines) - MAX_DIFF_LINES
    out = [_cut(line) for line in lines[:MAX_DIFF_LINES]]
    if rest > 0:
        out.append(f"... {rest} more lines")
    return "\n".join(out)


def _describe(index: int, event: dict, at: ValueAt) -> str:
    name = f"Event {index} ({event.get('event')} {event.get('uuid')})"
    if at.kind == "missing_in_log":
        return f"{name} differs at /events/{index}{at.pointer}: the store has {_short(at.stored)} and the .eval does not."
    if at.kind == "missing_in_store":
        return f"{name} differs at /events/{index}{at.pointer}: the .eval has {_short(at.logged)} and the store does not."
    if at.kind == "length":
        return (
            f"{name} differs at /events/{index}{at.pointer}: the store has {at.stored} "
            f"elements, the .eval has {at.logged}."
        )
    return (
        f"{name} differs at /events/{index}{at.pointer}: "
        f"store has {_short(at.stored)}, .eval has {_short(at.logged)}."
    )


def compare_events(stored: list[RebuiltEvent], logged: list[dict]) -> Mismatch | None:
    """First difference between rebuilt events and logged events, or ``None``."""
    shared = min(len(stored), len(logged))
    for index in range(shared):
        got = stored[index]
        if json_equal(got.data, logged[index]):
            continue
        at = first_difference(got.data, logged[index])
        assert at is not None  # json_equal said they differ
        return Mismatch(
            index=index,
            pointer=f"/events/{index}{at.pointer}",
            kind=at.kind,
            origin_seq=got.seq,
            message=_describe(index, got.data, at),
            diff=event_diff(got.data, logged[index]),
        )
    if len(stored) != len(logged):
        index = shared
        origin = stored[index].seq if index < len(stored) else None
        side = "more" if len(logged) > len(stored) else "fewer"
        return Mismatch(
            index=index,
            pointer=f"/events/{index}",
            kind="length",
            origin_seq=origin,
            message=(
                f".eval has {len(logged)} events, the store has {len(stored)}: "
                f"the .eval has {side} than the store from /events/{index}."
            ),
            diff="",
        )
    return None
