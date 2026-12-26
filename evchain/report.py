"""Text rendering: CJK-aware column alignment, report bodies, the tamper matrix."""

from __future__ import annotations

import unicodedata

from .adversary import RowResult
from .checker import CheckReport


def display_width(text: str) -> int:
    """Terminal columns a string occupies (CJK wide = 2, combining = 0)."""
    width = 0
    for ch in text:
        if unicodedata.combining(ch):
            continue
        width += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return width


def pad(text: str, width: int, align: str = "left") -> str:
    gap = max(0, width - display_width(text))
    if align == "right":
        return " " * gap + text
    if align == "center":
        left = gap // 2
        return " " * left + text + " " * (gap - left)
    return text + " " * gap


def render_table(
    headers: list[str], rows: list[list[str]], aligns: list[str] | None = None
) -> str:
    """A fixed-width table whose columns line up on display width, not len()."""
    aligns = aligns or ["left"] * len(headers)
    widths = [display_width(h) for h in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], display_width(cell))
    lines = ["  ".join(pad(h, widths[i], aligns[i]) for i, h in enumerate(headers)).rstrip()]
    lines.append("  ".join("-" * widths[i] for i in range(len(headers))))
    for row in rows:
        lines.append(
            "  ".join(pad(cell, widths[i], aligns[i]) for i, cell in enumerate(row)).rstrip()
        )
    return "\n".join(lines)


def _indent(text: str, prefix: str = "    ") -> str:
    return "\n".join(prefix + line for line in text.splitlines())


def format_report(report: CheckReport, show_diff: bool = True) -> str:
    out: list[str] = []
    out.append(f"evals: {', '.join(report.evals) or '(none)'}")
    out.append(f"findings: {len(report.findings)}")
    for index, f in enumerate(report.findings, start=1):
        where = []
        if f.eval_id:
            where.append(f"eval={f.eval_id}")
        if f.key:
            where.append(f"key={f.key}")
        out.append(f"  {index:>2}. [{f.kind}] {' '.join(where)}")
        out.append(f"      {f.message}")
        if f.pointer:
            out.append(f"      pointer: {f.pointer}")
        if f.origin_seq is not None:
            out.append(f"      origin: record seq={f.origin_seq} ({f.origin_key})")
        if show_diff and f.diff:
            out.append("      diff (store -> .eval):")
            out.append(_indent(f.diff, "        "))
    out.append(f"samples compared: {report.samples_compared}")
    for label, items in (
        ("stopped", report.stopped),
        ("not_logged", report.not_logged),
        ("inconclusive_evals", report.inconclusive_evals),
        ("inconclusive_samples", report.inconclusive_samples),
    ):
        out.append(f"{label}: {', '.join(items) if items else '(none)'}")
    out.append(f"verdict: {report.verdict()} (exit {report.exit_code})")
    return "\n".join(out)


def format_matrix(results: list[RowResult]) -> str:
    rows: list[list[str]] = []
    for r in results:
        located = "-" if r.located is None else ("✓" if r.located else "✗")
        rows.append(
            [
                r.case.id,
                r.case.label,
                r.case.surface,
                ", ".join(r.expected_kinds) or "（无）",
                ", ".join(r.kinds) or "（无）",
                located,
                "PASS" if r.passed else "FAIL",
            ]
        )
    table = render_table(
        ["ID", "篡改/场景", "攻击面", "期望 findings", "实际 findings", "归因", "结果"],
        rows,
    )
    passed = sum(1 for r in results if r.passed)
    failed = [r for r in results if not r.passed]
    lines = [table, "", f"matrix: {passed}/{len(results)} PASS"]
    attributed = [r for r in results if r.located is not None]
    if attributed:
        hit = sum(1 for r in attributed if r.located)
        lines.append(f"attribution (pointer / origin record): {hit}/{len(attributed)} exact")
    blind = [r for r in results if r.case.surface == "design-boundary"]
    for r in blind:
        lines.append(
            f"design boundary: {r.case.id} — {r.case.label}: expected no finding, got "
            f"{', '.join(r.kinds) or 'none'}"
        )
    for r in failed:
        lines.append(f"FAIL {r.case.id}: {r.detail}")
    return "\n".join(lines)
