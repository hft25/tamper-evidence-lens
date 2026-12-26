"""The checker: verify a tamper-evident store against the ``.eval`` files.

Two halves, mirroring the upstream design:

* **store-only structure** (:func:`_read_eval`): listing versions (an overwrite
  or delete marker), the start record and the nonce every record must carry,
  attempt listing, record count continuity, late versions of completed events,
  and whether a sample's events can be rebuilt at all;
* **store vs log** (:func:`_compare_eval_file`): every sample in an ``.eval``
  file must match a closed attempt of its own eval, or of the nearest earlier
  eval on the prior-eval (retry) chain; every sample the eval closing record
  lists as logged must be in the file.

Findings are *evidence of tampering*. Everything the checker cannot settle
because the run stopped (``stopped`` / ``not_logged`` / ``inconclusive``) is
listed, not a finding.

Deviation from upstream, on purpose: rescore chains (``rescores/...``) are out
of scope and reported as ``unsupported_rescore``; a sample record's attachments
/ message / call pools are carried as empty lists.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from . import records as rec
from .compare import compare_events
from .rebuild import RebuiltEvent, event_version_problems, rebuild_events
from .scenario import EvalFile, LoggedSample
from .store import MemoryStore

FINDING_KINDS = (
    "settings",
    "overwrite",
    "malformed_record",
    "unsupported_rescore",
    "unreadable_record",
    "missing_start",
    "nonce",
    "unlisted_attempt",
    "record_count",
    "late_event_version",
    "unstored_eval",
    "unstored_sample",
    "missing_eval_file",
    "missing_sample",
    "event_mismatch",
)


@dataclass
class Finding:
    kind: str
    message: str
    eval_id: str | None = None
    key: str | None = None
    diff: str | None = None
    pointer: str | None = None
    """First differing value as a JSON Pointer (``event_mismatch`` only)."""
    origin_seq: int | None = None
    """Store record that stored the contradicted event version (``event_mismatch``)."""
    origin_key: str | None = None

    def sort_key(self) -> tuple:
        return (self.eval_id or "", self.kind, self.key or "", self.message)


@dataclass
class FinalAttempt:
    closing: dict[str, Any]
    events: list[RebuiltEvent]


@dataclass
class NotLogged:
    """A closed sample not in the ``.eval`` file, and not listed as in it."""

    key: str
    sample_part: str


@dataclass
class StoredEval:
    eval_id: str
    findings: list[Finding]
    stopped: list[str]
    stopped_samples: set[str]
    attempted: set[str]
    closing: dict[str, Any] | None
    finals: dict[str, FinalAttempt]
    prior_eval_id: str | None
    nonce: str | None
    checked: bool = True


@dataclass
class Compared:
    findings: list[Finding]
    samples_compared: int
    not_logged: list[NotLogged] = field(default_factory=list)


@dataclass
class CheckReport:
    evals: list[str]
    findings: list[Finding]
    samples_compared: int
    stopped: list[str]
    not_logged: list[str]
    inconclusive_evals: list[str]
    inconclusive_samples: list[str]

    @property
    def tampering_evidence(self) -> bool:
        return bool(self.findings)

    @property
    def exit_code(self) -> int:
        """0: no evidence of tampering; 1: evidence of tampering detected."""
        return 1 if self.findings else 0

    def verdict(self) -> str:
        if self.findings:
            return f"evidence of tampering detected ({len(self.findings)} findings)"
        if self.inconclusive_samples or self.inconclusive_evals:
            return (
                "no evidence of tampering, but "
                f"{len(self.inconclusive_evals)} evals and "
                f"{len(self.inconclusive_samples)} samples are inconclusive"
            )
        return "no evidence of tampering"


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
def check(store: MemoryStore, files: dict[str, EvalFile]) -> CheckReport:
    findings: list[Finding] = [Finding("settings", m) for m in store.setup_problems()]

    listing = store.versions()  # newest first, like the object store lists
    live: dict[str, list] = defaultdict(list)
    for version in listing:
        if version.deleted:
            findings.append(
                Finding("overwrite", "Delete marker.", key=version.key)
            )
        else:
            live[version.key].append(version)

    by_key: dict[str, list] = {}
    for key, versions in live.items():
        if len(versions) > 1:
            findings.append(
                Finding(
                    "overwrite",
                    f"{len(versions)} versions: an overwrite got through. "
                    "The earliest is used.",
                    key=key,
                )
            )
        by_key[key] = versions

    def read(key: str) -> bytes:
        """The key's earliest version (the listing is newest first)."""
        try:
            return store.read(key, by_key[key][-1].version)
        except Exception as ex:  # noqa: BLE001
            raise rec.UnreadableRecord(f"Cannot read record {key}: {ex}") from ex

    evals: dict[str, list[str]] = defaultdict(list)
    for key in by_key:
        parts = key.split("/")
        if parts[0] == rec.RESCORES:
            findings.append(
                Finding(
                    "unsupported_rescore",
                    "Rescore records are out of scope of this lens.",
                    key=key,
                )
            )
        else:
            evals[parts[0]].append(key)

    for eval_id in sorted(files):
        if eval_id not in evals:
            findings.append(
                Finding(
                    "unstored_eval",
                    f"{files[eval_id].name} has no records in the store.",
                    eval_id=eval_id,
                )
            )

    stored = {
        eval_id: _read_eval(eval_id, sorted(keys), read)
        for eval_id, keys in sorted(evals.items())
    }
    compared = {
        eval_id: _compare_eval_file(eval_id, stored, files.get(eval_id))
        for eval_id in stored
    }

    for eval_id, se in stored.items():
        findings.extend(se.findings)
        findings.extend(compared[eval_id].findings)

    stopped = [entry for se in stored.values() for entry in se.stopped]
    not_logged = [
        item.key for c in compared.values() for item in c.not_logged
    ]
    inconclusive_evals = sorted(
        eval_id for eval_id, se in stored.items() if eval_id in se.stopped
    )
    unsettled = {
        (eval_id, part)
        for eval_id, se in stored.items()
        for part in se.stopped_samples
    } | {
        (eval_id, item.sample_part)
        for eval_id, c in compared.items()
        for item in c.not_logged
    }
    inconclusive_samples = sorted(
        f"{eval_id}/{part}"
        for eval_id, part in unsettled
        if not _closed_by_retry(stored, eval_id, part)
    )

    findings.sort(key=Finding.sort_key)
    return CheckReport(
        evals=sorted(evals),
        findings=findings,
        samples_compared=sum(c.samples_compared for c in compared.values()),
        stopped=stopped,
        not_logged=not_logged,
        inconclusive_evals=inconclusive_evals,
        inconclusive_samples=inconclusive_samples,
    )


# --------------------------------------------------------------------------- #
# Store-only structure
# --------------------------------------------------------------------------- #
def _read_eval(
    eval_id: str,
    keys: list[str],
    read,
) -> StoredEval:
    findings: list[Finding] = []
    stopped: list[str] = []

    def finding(kind: str, message: str, key: str | None = None) -> None:
        findings.append(Finding(kind, message, eval_id=eval_id, key=key))

    rule_attempted: set[str] = set()
    parsed: dict[str, dict[str, Any]] = {}
    for key in keys:
        kind = rec.record_kind(key)
        if kind is None:
            finding("malformed_record", "Not a key the eval writes.", key)
            continue
        parts = key.split("/")
        if len(parts) == 4:
            rule_attempted.add(parts[1])
        try:
            parsed[key] = rec.parse_record(kind, key, read(key))
        except rec.UnreadableRecord as ex:
            finding("unreadable_record", str(ex), key)

    start = parsed.get(rec.start_key(eval_id))
    if any(f.kind == "unreadable_record" for f in findings):
        return _unchecked(eval_id, findings, start, rule_attempted)
    if start is None:
        finding("missing_start", "No start record.")
        return _unchecked(eval_id, findings, None, rule_attempted)

    nonce: str = start["nonce"]
    prior_eval_id: str | None = start.get("prior_eval_id")

    attempts: dict[tuple[str, str], dict[str, dict[str, Any]]] = defaultdict(dict)
    eval_closing: dict[str, Any] | None = None
    for key, record in parsed.items():
        if record.get("nonce") != nonce:
            finding("nonce", "Nonce differs from the start record's.", key)
        parts = key.split("/")
        if record["type"] == "eval_closing":
            eval_closing = record
        elif len(parts) == 4:
            attempts[(parts[1], parts[2])][parts[3]] = record

    if eval_closing is None:
        stopped.append(eval_id)
    listed = {
        (rec.sample_key_part(a["sample_id"], a["epoch"]), str(a["attempt"]))
        for a in (eval_closing or {}).get("samples", [])
    }
    attempted = (
        rule_attempted
        | {part for part, _ in listed}
        | set((eval_closing or {}).get("logged", []))
    )

    finals: dict[str, FinalAttempt] = {}
    stopped_samples: set[str] = set()
    for sample_part, attempt in sorted(set(attempts) | listed):
        records = attempts.get((sample_part, attempt), {})
        prefix = rec.attempt_prefix(eval_id, sample_part, attempt)
        if eval_closing is not None and (sample_part, attempt) not in listed:
            finding("unlisted_attempt", "Not in the eval's closing record.", prefix)
        sample_records = sorted(
            (r for r in records.values() if r["type"] == "sample"),
            key=lambda r: r["seq"],
        )
        seqs = [r["seq"] for r in sample_records]
        try:
            events = rebuild_events(sample_records)
            problems = event_version_problems(sample_records)
        except Exception as ex:  # noqa: BLE001
            finding(
                "unreadable_record",
                f"Cannot rebuild the events of {prefix} from its records: {ex}",
                prefix,
            )
            return _unchecked(eval_id, findings, start, attempted, nonce, prior_eval_id)
        closing = records.get(rec.CLOSING)
        if closing is None:
            stopped.append(prefix)
            stopped_samples.add(sample_part)
        else:
            if seqs != list(range(1, closing["records"] + 1)):
                finding(
                    "record_count",
                    f"Closing record counts {closing['records']} records, "
                    f"store has {seqs}.",
                    prefix,
                )
            current = finals.get(sample_part)
            if current is None or current.closing["sample"]["attempt"] < closing["sample"]["attempt"]:
                finals[sample_part] = FinalAttempt(closing, events)
        for seq, event_id, event_name, first_seq in problems:
            finding(
                "late_event_version",
                f"Record {seq}: new version of {event_name} event {event_id}, "
                f"stored complete in record {first_seq}.",
                prefix,
            )
    return StoredEval(
        eval_id=eval_id,
        findings=findings,
        stopped=stopped,
        stopped_samples=stopped_samples,
        attempted=attempted,
        closing=eval_closing,
        finals=finals,
        prior_eval_id=prior_eval_id,
        nonce=nonce,
    )


def _unchecked(
    eval_id: str,
    findings: list[Finding],
    start: dict[str, Any] | None,
    attempted: set[str],
    nonce: str | None = None,
    prior_eval_id: str | None = None,
) -> StoredEval:
    """An eval not checked further: no start, or a record is unreadable."""
    if start is not None:
        nonce = start["nonce"]
        prior_eval_id = start.get("prior_eval_id")
    return StoredEval(
        eval_id=eval_id,
        findings=findings,
        stopped=[],
        stopped_samples=set(),
        attempted=attempted,
        closing=None,
        finals={},
        prior_eval_id=prior_eval_id,
        nonce=nonce,
        checked=False,
    )


# --------------------------------------------------------------------------- #
# Store vs log
# --------------------------------------------------------------------------- #
def _compare_eval_file(
    eval_id: str,
    evals: dict[str, StoredEval],
    file: EvalFile | None,
) -> Compared:
    findings: list[Finding] = []
    stored = evals[eval_id]

    if file is None:
        named_by = sorted(
            other
            for other, se in evals.items()
            if other != eval_id and se.prior_eval_id == eval_id
        )
        # a retry that closed its own samples is named by the retry's prior id
        if not named_by and (stored.closing is not None or stored.finals):
            findings.append(
                Finding(
                    "missing_eval_file",
                    "No .eval file in the log dir has this eval id.",
                    eval_id=eval_id,
                )
            )
        return Compared(findings, 0)
    if not stored.checked:
        return Compared(findings, 0)

    not_logged: list[NotLogged] = []

    def missing_sample(message: str, key: str, sample_part: str) -> None:
        if stored.closing is None or sample_part not in stored.closing["logged"]:
            not_logged.append(NotLogged(key, sample_part))
        else:
            findings.append(Finding("missing_sample", message, eval_id=eval_id, key=key))

    # (key, note, source eval id, sample_part, final attempt)
    to_compare: list[tuple[str, str, str, str, FinalAttempt]] = []
    for sample_part, final in stored.finals.items():
        attempt = final.closing["sample"]["attempt"]
        to_compare.append(
            (rec.attempt_prefix(eval_id, sample_part, attempt), "", eval_id, sample_part, final)
        )

    by_member = {s.member: s for s in file.samples}
    for sample in file.samples:
        if sample.member != rec.canonical_member(sample.id, sample.epoch):
            findings.append(
                Finding(
                    "unstored_sample",
                    f"A sample member under a name the eval never writes "
                    f"(it writes samples/<id>_epoch_<epoch>.json): {sample.member}",
                    eval_id=eval_id,
                    key=f"{eval_id}/{sample.member}",
                )
            )
    log_parts = {rec.sample_key_part(s.id, s.epoch) for s in file.samples}

    unstored: set[str] = set()
    for sample_part in sorted(log_parts - set(stored.finals)):
        earlier = _earlier_attempt(evals, stored.prior_eval_id, sample_part)
        if earlier is None or isinstance(earlier, str):
            unstored.add(sample_part)
            findings.append(
                Finding(
                    "unstored_sample",
                    earlier
                    or "In the .eval file, with no closed attempt in the store"
                    + (
                        f" for this eval, the prior eval {stored.prior_eval_id} "
                        "or the evals it reused from."
                        if stored.prior_eval_id
                        else "."
                    ),
                    eval_id=eval_id,
                    key=f"{eval_id}/{sample_part}",
                )
            )
            continue
        source, final = earlier
        attempt = final.closing["sample"]["attempt"]
        to_compare.append(
            (
                f"{eval_id}/{sample_part}",
                f" (reused from {source}/{sample_part}/{attempt})",
                source,
                sample_part,
                final,
            )
        )

    if stored.closing is not None:
        listed = set(stored.closing["logged"])
        for sample_part in sorted(listed - set(stored.finals) - log_parts):
            findings.append(
                Finding(
                    "missing_sample",
                    f"Not in {file.name}. The eval closing record lists it as in the "
                    ".eval file when the eval finished.",
                    eval_id=eval_id,
                    key=f"{eval_id}/{sample_part}",
                )
            )
        for sample_part in sorted(log_parts - listed - unstored):
            findings.append(
                Finding(
                    "unstored_sample",
                    "In the .eval file, but the eval closing record does not list "
                    "it as in the .eval file when the eval finished.",
                    eval_id=eval_id,
                    key=f"{eval_id}/{sample_part}",
                )
            )

    compared = 0
    for key, note, source, sample_part, final in to_compare:
        ref = final.closing["sample"]
        member_name = rec.canonical_member(ref["sample_id"], ref["epoch"])
        member: LoggedSample | None = by_member.get(member_name)
        if member is None:
            missing_sample(
                f"Sample {ref['sample_id']} epoch {ref['epoch']} is not in {file.name}{note}.",
                key,
                sample_part,
            )
            continue
        if (member.id, member.epoch) != (ref["sample_id"], ref["epoch"]):
            findings.append(
                Finding(
                    "unstored_sample",
                    f"The sample member of sample {ref['sample_id']} epoch {ref['epoch']} "
                    f"has id and epoch {[member.id, member.epoch]}; the store has "
                    f"{[ref['sample_id'], ref['epoch']]}{note}.",
                    eval_id=eval_id,
                    key=key,
                )
            )
        compared += 1
        mismatch = compare_events(final.events, member.events)
        if mismatch is not None:
            origin_key = (
                f"{source}/{sample_part}/{ref['attempt']}/{mismatch.origin_seq}"
                if mismatch.origin_seq is not None
                else None
            )
            findings.append(
                Finding(
                    "event_mismatch",
                    f"{mismatch.message}{note}",
                    eval_id=eval_id,
                    key=key,
                    diff=mismatch.diff,
                    pointer=mismatch.pointer,
                    origin_seq=mismatch.origin_seq,
                    origin_key=origin_key,
                )
            )
    return Compared(findings, compared, not_logged)


def _earlier_attempt(
    evals: dict[str, StoredEval], prior_eval_id: str | None, sample_part: str
) -> tuple[str, FinalAttempt] | str | None:
    """Nearest eval on the prior-eval chain that closed the sample.

    Returns the ``(eval_id, FinalAttempt)``, a reason string when the chain
    stopped the sample without closing it, or ``None`` when nothing on the
    chain knows it.
    """
    current = prior_eval_id
    seen: set[str] = set()
    stopped_reason: str | None = None
    while current and current not in seen:
        seen.add(current)
        se = evals.get(current)
        if se is None:
            return None
        if sample_part in se.finals:
            return current, se.finals[sample_part]
        if sample_part in se.stopped_samples:
            stopped_reason = (
                f"In the .eval file; the prior eval {current} stopped this "
                "sample, and no eval on its chain closed it."
            )
        current = se.prior_eval_id
    return stopped_reason


def _closed_by_retry(evals: dict[str, StoredEval], eval_id: str, sample_part: str) -> bool:
    """Whether a later eval whose prior chain includes ``eval_id`` ran the sample."""
    for other_id, other in evals.items():
        if other_id == eval_id or sample_part not in other.attempted:
            continue
        current = other.prior_eval_id
        seen: set[str] = set()
        while current and current not in seen:
            if current == eval_id:
                return True
            seen.add(current)
            parent = evals.get(current)
            current = parent.prior_eval_id if parent else None
    return False
