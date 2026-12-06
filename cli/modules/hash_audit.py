"""Hash Identifier & OWASP Storage Policy Auditor CLI module."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from cli.core.reporter import (
    export_hash_audit_markdown,
    export_json,
    render_hash_audit_terminal,
)
from cli.core.runner import EngineError, run_engine_json


def register_subcommand(subparsers: argparse._SubParsersAction) -> None:
    """Attach the `hash` command to the root CLI parser."""
    p_hash = subparsers.add_parser(
        "hash",
        help="Identify hash formats and audit OWASP password-storage posture",
    )
    p_hash.add_argument(
        "target",
        help="A single hash string (quote '...' if it contains $) or path to a file of hashes",
    )
    p_hash.add_argument("--out-json", help="Export structured JSON audit report to file")
    p_hash.add_argument("--out-md", help="Export Markdown audit report to file")
    p_hash.set_defaults(func=_cmd_hash)


def _cmd_hash(args: argparse.Namespace) -> int:
    candidate_path = Path(args.target).expanduser()
    if candidate_path.is_file():
        engine_args = ["file", str(candidate_path.resolve())]
    else:
        engine_args = ["string", args.target]

    try:
        report = run_engine_json("hash-audit", engine_args)
    except EngineError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    render_hash_audit_terminal(report)
    if args.out_json:
        saved = export_json(report, args.out_json)
        print(f"Saved JSON report: {saved}")
    if args.out_md:
        saved = export_hash_audit_markdown(report, args.out_md)
        print(f"Saved Markdown report: {saved}")
    return 0
