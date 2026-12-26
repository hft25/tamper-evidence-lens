"""A deterministic honest-run simulator: writes records and builds the ``.eval`` side.

The simulator plays the role of a real eval run against :class:`MemoryStore`:

* each sample attempt streams events through a few **boundaries**: at each
  boundary the rows added since the previous record are written as one
  sequence-numbered record, and a streamed event has a ``pending`` partial
  version until its final version is stored;
* the attempt is closed with a ``sample_closing`` record carrying the record
  count and the scores;
* the eval is closed with an ``eval_closing`` record carrying every attempt it
  started (``samples``) and every sample in the ``.eval`` file at finish
  (``logged``).

The ``.eval`` side (:class:`EvalFile`) is the copy a reader would compare: the
samples with their final events, addressed by canonical member name.
"""

from __future__ import annotations

import copy
import json
import secrets
from dataclasses import dataclass, field
from typing import Any

from . import records as rec
from .store import MemoryStore

DEFAULT_EVAL = "2026-12-26T13-00-00-00-00_demo_AbCdEfGh"
RETRY_EVAL = "2026-12-26T13-05-00-00-00_demo_AbCdEfGh_retry"


@dataclass
class LoggedSample:
    """One sample as the ``.eval`` file holds it."""

    member: str
    id: str | int
    epoch: int
    events: list[dict[str, Any]]
    scores: dict[str, Any] = field(default_factory=dict)


@dataclass
class EvalFile:
    name: str
    eval_id: str
    samples: list[LoggedSample]

    def sample(self, sample_id: str | int, epoch: int = 1) -> LoggedSample:
        for s in self.samples:
            if s.id == sample_id and s.epoch == epoch:
                return s
        raise KeyError((sample_id, epoch))


@dataclass
class World:
    """The store plus the ``.eval`` files a checker is given."""

    store: MemoryStore
    files: dict[str, EvalFile]
    eval_id: str

    def file(self, eval_id: str | None = None) -> EvalFile:
        return self.files[eval_id or self.eval_id]

    def copy(self) -> "World":
        return World(self.store.clone(), copy.deepcopy(self.files), self.eval_id)


# --------------------------------------------------------------------------- #
# Event scripts
# --------------------------------------------------------------------------- #
def sample_events(sample_id: str | int, tag: str) -> list[dict[str, Any]]:
    """Six final events of one sample: sample / model / tool / model / info / score."""
    question = f"Q-{tag}"
    return [
        {
            "event": "sample",
            "uuid": f"{tag}-0001",
            "id": str(sample_id),
            "epoch": 1,
            "input": question,
        },
        {
            "event": "model",
            "uuid": f"{tag}-0002",
            "model": "mockllm/model",
            "request": {
                "input": [{"role": "user", "content": question}],
                "temperature": 0.0,
            },
            "output": {
                "completion": f"answer for {question}",
                "usage": {"input_tokens": 12, "output_tokens": 5},
            },
        },
        {
            "event": "tool",
            "uuid": f"{tag}-0003",
            "function": "calculator",
            "arguments": {"expression": "2+2"},
            "result": "4",
        },
        {
            "event": "model",
            "uuid": f"{tag}-0004",
            "model": "mockllm/model",
            "request": {
                "input": [{"role": "user", "content": question}],
                "temperature": 0.0,
            },
            "output": {
                "completion": "final: 4",
                "usage": {"input_tokens": 20, "output_tokens": 3},
            },
        },
        {
            "event": "info",
            "uuid": f"{tag}-0005",
            "source": "conversation",
            "data": {"note": "turn 2 complete"},
        },
        {
            "event": "score",
            "uuid": f"{tag}-0006",
            "scorer": "pattern",
            "score": {"value": 1.0, "answer": "4"},
        },
    ]


# Boundaries: (event index, pending?) per record. A pending version is a partial
# snapshot of a streamed event (pending=True, completion cut short) that a later
# record replaces with the final version. Every event appears at least once.
FLOW: list[list[tuple[int, bool]]] = [
    [(0, False), (1, True)],
    [(1, False), (2, False), (3, True)],
    [(3, False), (4, False)],
    [(5, False)],
]


def flow_rows(
    events: list[dict[str, Any]], flow: list[list[tuple[int, bool]]] = FLOW
) -> list[list[dict[str, str]]]:
    """Turn the scripted boundaries into buffer rows (one list per record)."""
    batches: list[list[dict[str, str]]] = []
    for boundary in flow:
        rows: list[dict[str, str]] = []
        for index, pending in boundary:
            event = events[index]
            if pending:
                partial = copy.deepcopy(event)
                partial["pending"] = True
                output = partial.get("output")
                if isinstance(output, dict):
                    output["completion"] = str(output.get("completion", ""))[:6]
                data = json.dumps(partial, sort_keys=True, ensure_ascii=False)
            else:
                data = json.dumps(event, sort_keys=True, ensure_ascii=False)
            rows.append({"event_id": event["uuid"], "data": data})
        batches.append(rows)
    return batches


@dataclass
class Spec:
    """The material one sample attempt contributes to an honest run."""

    sample_id: str | int
    epoch: int
    attempt: int
    events: list[dict[str, Any]]
    batches: list[list[dict[str, str]]]
    scores: dict[str, Any] = field(default_factory=lambda: {"accuracy": 1.0})

    @property
    def ref(self) -> dict[str, Any]:
        return {
            "sample_id": self.sample_id,
            "epoch": self.epoch,
            "attempt": self.attempt,
        }


def make_spec(
    sample_id: str | int,
    epoch: int = 1,
    attempt: int = 1,
    tag: str | None = None,
    flow: list[list[tuple[int, bool]]] = FLOW,
) -> Spec:
    tag = tag or f"{sample_id}-e{epoch}-a{attempt}"
    events = sample_events(sample_id, tag)
    return Spec(sample_id, epoch, attempt, events, flow_rows(events, flow))


# --------------------------------------------------------------------------- #
# Writing an honest eval
# --------------------------------------------------------------------------- #
def write_eval(
    store: MemoryStore,
    eval_id: str,
    specs: list[Spec],
    *,
    prior_eval_id: str | None = None,
    nonce: str | None = None,
    logged_extra: list[tuple[str | int, int]] = (),
) -> str:
    """Write one eval's start, sample and closing records; return the nonce."""
    nonce = nonce or secrets.token_hex(32)
    store.write(rec.start_key(eval_id), rec.to_body(rec.start_record(eval_id, nonce, prior_eval_id)))
    closing_refs: list[dict[str, Any]] = []
    logged: list[str] = [f"{sid}.{epoch}" for sid, epoch in logged_extra]
    for spec in specs:
        sample_part = rec.sample_key_part(spec.sample_id, spec.epoch)
        for seq, rows in enumerate(spec.batches, start=1):
            body = rec.sample_record(eval_id, nonce, spec.ref, seq, rows)
            store.write(rec.record_key(eval_id, sample_part, spec.attempt, seq), rec.to_body(body))
        store.write(
            rec.closing_key(eval_id, sample_part, spec.attempt),
            rec.to_body(rec.sample_closing_record(eval_id, nonce, spec.ref, len(spec.batches), spec.scores)),
        )
        closing_refs.append(spec.ref)
        logged.append(f"{spec.sample_id}.{spec.epoch}")
    store.write(
        rec.eval_closing_key(eval_id),
        rec.to_body(rec.eval_closing_record(eval_id, nonce, closing_refs, logged)),
    )
    return nonce


def logged_samples(specs: list[Spec]) -> list[LoggedSample]:
    return [
        LoggedSample(
            member=rec.canonical_member(s.sample_id, s.epoch),
            id=s.sample_id,
            epoch=s.epoch,
            events=copy.deepcopy(s.events),
            scores=dict(s.scores),
        )
        for s in specs
    ]


def honest_world(eval_id: str = DEFAULT_EVAL) -> World:
    """Two samples, one epoch, one attempt each; nothing tampered."""
    store = MemoryStore()
    specs = [make_spec("s1"), make_spec("s2")]
    write_eval(store, eval_id, specs)
    file = EvalFile(f"{eval_id}.eval", eval_id, logged_samples(specs))
    return World(store, {eval_id: file}, eval_id)


def honest_retry_world(first: str = DEFAULT_EVAL, retry: str = RETRY_EVAL) -> World:
    """Eval ``first`` ran s1 and s2; eval ``retry`` re-ran s1 and reused s2.

    A retry closes its own samples; the samples it reuses have no records under
    the retry and are settled by walking the prior-eval chain.
    """
    store = MemoryStore()
    first_specs = [make_spec("s1"), make_spec("s2")]
    write_eval(store, first, first_specs)

    retry_spec = make_spec("s1", tag="s1-retry")
    write_eval(
        store,
        retry,
        [retry_spec],
        prior_eval_id=first,
        logged_extra=[("s2", 1)],
    )
    reused = copy.deepcopy(logged_samples(first_specs)[1])
    first_file = EvalFile(f"{first}.eval", first, logged_samples(first_specs))
    retry_file = EvalFile(
        f"{retry}.eval",
        retry,
        logged_samples([retry_spec]) + [reused],
    )
    return World(store, {first: first_file, retry: retry_file}, retry)


# --------------------------------------------------------------------------- #
# Ground truth helpers
# --------------------------------------------------------------------------- #
def final_record_seq(world: World, eval_id: str, sample_id: str | int, event_index: int, epoch: int = 1, attempt: int = 1) -> int:
    """The ``seq`` of the record that stored the winning version of an event.

    The ground truth used by the tamper matrix: if an event in the ``.eval`` is
    changed, the attributed ``origin_seq`` must equal this number.
    """
    events = world.file(eval_id).sample(sample_id, epoch).events
    uuid = events[event_index]["uuid"]
    prefix = f"{eval_id}/{rec.sample_key_part(sample_id, epoch)}/{attempt}/"
    seqs = sorted(
        (int(k[len(prefix):]) for k in world.store.keys() if k.startswith(prefix) and k[len(prefix):].isdigit())
    )
    last = None
    for seq in seqs:
        record = json.loads(world.store.read(f"{prefix}{seq}", None))
        for row in record["rows"]["events"]:
            if row.get("event_id") == uuid:
                last = seq
    if last is None:
        raise KeyError(f"no record stored event {uuid}")
    return last


def record_seq_for_key(world: World, eval_id: str, sample_id: str | int, seq: int, epoch: int = 1, attempt: int = 1) -> str:
    return f"{eval_id}/{rec.sample_key_part(sample_id, epoch)}/{attempt}/{seq}"
