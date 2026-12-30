"""CLI: agent-config-audit [PATH] [--format text|json|sarif] [--fail-on SEVERITY]"""

from __future__ import annotations

import argparse
import sys

from .report import to_json, to_sarif, to_text
from .rules import SEVERITY_ORDER
from .scanner import scan_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-config-audit",
        description="Static security scanner for AI-agent and MCP server configuration. "
                    "Reads files only - never executes scanned content.")
    parser.add_argument("path", nargs="?", default=".",
                        help="file or directory to scan (default: current directory)")
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    parser.add_argument("--fail-on", choices=tuple(SEVERITY_ORDER), default="high",
                        help="exit 1 if any finding is at or above this severity (default: high)")
    parser.add_argument("--exclude", action="append", default=[], metavar="SUBSTRING",
                        help="skip paths containing this substring (repeatable)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    findings = scan_path(args.path, exclude=tuple(args.exclude))
    print({"text": to_text, "json": to_json, "sarif": to_sarif}[args.format](findings))
    threshold = SEVERITY_ORDER[args.fail_on]
    return 1 if any(SEVERITY_ORDER[f.severity] >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
