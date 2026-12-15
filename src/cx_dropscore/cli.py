"""Command-line entry point."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from cx_dropscore import __version__
from cx_dropscore.checks import analyze
from cx_dropscore.report import render
from cx_dropscore.showtech import load_showtech


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cx-dropscore",
        description="Drop, congestion and transceiver report from AOS-CX show tech / support files.",
    )
    parser.add_argument("path", type=Path, help="showtech.txt or support-files directory")
    parser.add_argument("-o", "--output", type=Path, help="write Markdown report to this file (default: stdout)")
    parser.add_argument("--top", type=int, default=20, help="rows per table (default: 20)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    try:
        showtech = load_showtech(args.path)
    except FileNotFoundError as exc:
        parser.error(str(exc))

    report = render(analyze(showtech), top=args.top)
    if args.output:
        args.output.write_text(report, encoding="utf-8")
        print(f"Report written to {args.output}", file=sys.stderr)
    else:
        print(report)
    return 0
