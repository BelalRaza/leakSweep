"""Command line entry point.

    leaksweep scan PATH [--no-history] [--format md|json] [-o FILE] [--fail-on LEVEL]

The exit code makes it usable in CI: 0 means nothing at or above the
--fail-on severity, 1 means something real was found, 2 means a usage error.
"""

import argparse
import sys
from pathlib import Path

from .report import to_json, to_markdown
from .rules import SEVERITIES
from .scanner import scan
from .triage import PLACEHOLDER


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="leaksweep", description="Find leaked secrets in a folder and its git history.")
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="scan a folder or git repository")
    s.add_argument("path", help="folder to scan")
    s.add_argument("--no-history", action="store_true", help="scan only the current files, not git history")
    s.add_argument("--format", choices=["md", "json"], default="md", help="report format (default: md)")
    s.add_argument("-o", "--output", help="write the report to this file instead of the screen")
    s.add_argument(
        "--fail-on", choices=SEVERITIES[1:] + ["never"], default="high",
        help="exit with code 1 if a non-placeholder finding is at or above this severity (default: high)",
    )
    s.add_argument("--hide-placeholders", action="store_true", help="leave placeholders out of the Markdown report")
    return parser


def should_fail(findings, fail_on: str) -> bool:
    if fail_on == "never":
        return False
    floor = SEVERITIES.index(fail_on)
    return any(f.verdict != PLACEHOLDER and SEVERITIES.index(f.severity) >= floor for f in findings)


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    root = Path(args.path)
    if not root.is_dir():
        print(f"leaksweep: {root} is not a folder", file=sys.stderr)
        return 2

    result = scan(root, include_history=not args.no_history)
    report = to_json(result) if args.format == "json" else to_markdown(result, not args.hide_placeholders)

    if args.output:
        Path(args.output).write_text(report, encoding="utf-8")
        real = sum(1 for f in result.findings if f.verdict != PLACEHOLDER)
        print(f"leaksweep: {real} finding(s) to look at, report written to {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(report)

    return 1 if should_fail(result.findings, args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
