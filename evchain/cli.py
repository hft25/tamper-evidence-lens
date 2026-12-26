"""Command line: ``python -m evchain demo | matrix | bench``."""

from __future__ import annotations

import argparse
import sys

from .adversary import edit_model_output, run_matrix
from .bench import run_bench
from .checker import check
from .report import format_matrix, format_report, render_table
from .scenario import honest_world


def _cmd_demo(_: argparse.Namespace) -> int:
    print("== 1) 诚实运行 ==")
    world = honest_world()
    print(format_report(check(world.store, world.files), show_diff=False))
    print()
    print("== 2) 篡改 .eval：把 s1 第 2 条事件（model）的 output.completion 改掉 ==")
    tampered, _ = edit_model_output()
    report = check(tampered.store, tampered.files)
    print(format_report(report))
    return report.exit_code


def _cmd_matrix(args: argparse.Namespace) -> int:
    results = run_matrix()
    print(format_matrix(results))
    return 0 if all(r.passed for r in results) else 1


def _cmd_bench(args: argparse.Namespace) -> int:
    results = run_bench(repeats=args.repeats)
    print(render_table(["指标", "结果"], [[r.name, r.value] for r in results]))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="evchain",
        description="Tamper-evidence lens: check a tamper-evident store against .eval logs.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="诚实运行 vs 一次篡改").set_defaults(func=_cmd_demo)
    sub.add_parser("matrix", help="跑篡改字母表检测矩阵").set_defaults(func=_cmd_matrix)
    bench = sub.add_parser("bench", help="比较基线与带归因比较的耗时")
    bench.add_argument("--repeats", type=int, default=30)
    bench.set_defaults(func=_cmd_bench)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
