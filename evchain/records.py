"""Record grammar, key naming and validation for the tamper-evident evidence store.

Zero third-party dependencies: records are plain ``dict`` objects serialized to
JSON bytes, validated by hand (:func:`parse_record`) instead of pydantic.

Key grammar (under the store prefix, all relative keys)::

    <eval-id>/start
    <eval-id>/closing
    <eval-id>/<sample-id>.<epoch>/<attempt>/<seq>
    <eval-id>/<sample-id>.<epoch>/<attempt>/closing

``<sample-id>`` inside a key is URL-quoted with ``safe=""`` so a ``/`` in the id
cannot add a key level (the epoch is the digits after the last ``.``).
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import quote

STORE_VERSION = 1
"""The store format version every record written by this module carries."""

START = "start"
CLOSING = "closing"
RESCORES = "rescores"

# Finding the record kinds a key may name -> the ``type`` field it must carry.
_KIND_TYPES = {
    "start": "start",
    "eval_closing": "eval_closing",
    "sample": "sample",
    "sample_closing": "sample_closing",
}


class UnreadableRecord(Exception):
    """A record the checker cannot read or parse.

    Reported as an ``unreadable_record`` finding; the eval it belongs to is not
    checked further.
    """


class NewerStoreVersion(UnreadableRecord):
    """A record of a store format version later than this module reads."""


# --------------------------------------------------------------------------- #
# Key naming
# --------------------------------------------------------------------------- #
def sample_key_part(sample_id: str | int, epoch: int) -> str:
    """``<quoted sample-id>.<epoch>`` — one path segment of a sample key."""
    return f"{quote(str(sample_id), safe='')}.{epoch}"


def canonical_member(sample_id: str | int, epoch: int) -> str:
    """The zip member name an ``.eval`` log writes a sample under."""
    return f"samples/{quote(str(sample_id), safe='')}_epoch_{epoch}.json"


def start_key(eval_id: str) -> str:
    return f"{eval_id}/{START}"


def eval_closing_key(eval_id: str) -> str:
    return f"{eval_id}/{CLOSING}"


def attempt_prefix(eval_id: str, sample_part: str, attempt: int | str) -> str:
    return f"{eval_id}/{sample_part}/{attempt}"


def record_key(eval_id: str, sample_part: str, attempt: int | str, seq: int) -> str:
    return f"{eval_id}/{sample_part}/{attempt}/{seq}"


def closing_key(eval_id: str, sample_part: str, attempt: int | str) -> str:
    return f"{eval_id}/{sample_part}/{attempt}/{CLOSING}"


def record_kind(key: str) -> str | None:
    """The record kind a key names, or ``None`` if the eval never writes it.

    Returns one of ``start``, ``eval_closing``, ``sample``, ``sample_closing``.
    """
    parts = key.split("/")
    if len(parts) == 2:
        if parts[1] == START:
            return "start"
        if parts[1] == CLOSING:
            return "eval_closing"
        return None
    if len(parts) == 4:
        _, sample_part, attempt, last = parts
        if not sample_part or not attempt.isdigit():
            return None
        if last == CLOSING:
            return "sample_closing"
        if last.isdigit():
            return "sample"
    return None


# --------------------------------------------------------------------------- #
# Serialization
# --------------------------------------------------------------------------- #
def to_body(record: dict[str, Any]) -> bytes:
    """Canonical bytes of a record body."""
    return json.dumps(
        record, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise UnreadableRecord(message)


def _validate_ref(ref: Any) -> None:
    _require(isinstance(ref, dict), "sample reference is not an object")
    _require("sample_id" in ref, "sample reference has no sample_id")
    _require(_is_int(ref.get("epoch")), "sample reference has no integer epoch")
    _require(_is_int(ref.get("attempt")), "sample reference has no integer attempt")


def parse_record(kind: str, key: str, body: bytes) -> dict[str, Any]:
    """Parse and validate one record body against the kind its key names.

    Raises:
       NewerStoreVersion: the record's ``version`` is later than we read.
       UnreadableRecord: not JSON, not an object, wrong ``type``, missing field.
    """
    try:
        record = json.loads(body.decode("utf-8"))
    except Exception as ex:  # noqa: BLE001 - every parse failure is the same finding
        raise UnreadableRecord(f"Record {key} is not JSON: {ex}") from ex
    _require(isinstance(record, dict), f"Record {key} is not a JSON object")

    version = record.get("version")
    _require(
        _is_int(version) and version >= 1,
        f"Record {key} has no valid version.",
    )
    if version > STORE_VERSION:
        raise NewerStoreVersion(
            f"Record {key} has store format version {version}, newer than this "
            f"checker reads ({STORE_VERSION}); upgrade the checker."
        )
    expected = _KIND_TYPES[kind]
    _require(
        record.get("type") == expected,
        f"Record {key} has type {record.get('type')!r}, expected {expected!r}.",
    )
    _require(isinstance(record.get("eval_id"), str), f"Record {key} has no eval_id.")
    _require(isinstance(record.get("nonce"), str), f"Record {key} has no nonce.")

    if kind == "start":
        prior = record.get("prior_eval_id")
        _require(
            prior is None or isinstance(prior, str),
            f"Start record {key} has a non-string prior_eval_id.",
        )
    elif kind == "sample":
        _validate_ref(record.get("sample"))
        _require(_is_int(record.get("seq")) and record["seq"] >= 1,
                 f"Record {key} has no positive integer seq.")
        rows = record.get("rows")
        _require(isinstance(rows, dict), f"Record {key} has no rows object.")
        events = rows.get("events")
        _require(isinstance(events, list), f"Record {key} has no rows.events list.")
        for row in events:
            _require(
                isinstance(row, dict) and isinstance(row.get("data"), str),
                f"Record {key} has a row without string data.",
            )
    elif kind == "sample_closing":
        _validate_ref(record.get("sample"))
        _require(_is_int(record.get("records")) and record["records"] >= 0,
                 f"Record {key} has no non-negative integer records count.")
        _require(isinstance(record.get("scores"), dict),
                 f"Record {key} has no scores object.")
    elif kind == "eval_closing":
        _require(isinstance(record.get("samples"), list),
                 f"Record {key} has no samples list.")
        for ref in record["samples"]:
            _validate_ref(ref)
        _require(isinstance(record.get("logged"), list)
                 and all(isinstance(x, str) for x in record["logged"]),
                 f"Record {key} has no logged list of strings.")
    return record


# --------------------------------------------------------------------------- #
# Record builders (used by the honest-run simulator)
# --------------------------------------------------------------------------- #
def start_record(eval_id: str, nonce: str, prior_eval_id: str | None = None) -> dict:
    return {
        "version": STORE_VERSION,
        "type": "start",
        "eval_id": eval_id,
        "nonce": nonce,
        "prior_eval_id": prior_eval_id,
    }


def sample_record(
    eval_id: str,
    nonce: str,
    sample: dict[str, Any],
    seq: int,
    rows: list[dict[str, Any]],
) -> dict:
    return {
        "version": STORE_VERSION,
        "type": "sample",
        "eval_id": eval_id,
        "nonce": nonce,
        "sample": dict(sample),
        "seq": seq,
        "rows": {
            "events": list(rows),
            "attachments": [],
            "message_pool": [],
            "call_pool": [],
        },
    }


def sample_closing_record(
    eval_id: str,
    nonce: str,
    sample: dict[str, Any],
    records: int,
    scores: dict[str, Any],
) -> dict:
    return {
        "version": STORE_VERSION,
        "type": "sample_closing",
        "eval_id": eval_id,
        "nonce": nonce,
        "sample": dict(sample),
        "records": records,
        "scores": dict(scores),
    }


def eval_closing_record(
    eval_id: str,
    nonce: str,
    samples: list[dict[str, Any]],
    logged: list[str],
) -> dict:
    return {
        "version": STORE_VERSION,
        "type": "eval_closing",
        "eval_id": eval_id,
        "nonce": nonce,
        "status": "success",
        "samples": [dict(s) for s in samples],
        "logged": list(logged),
    }
