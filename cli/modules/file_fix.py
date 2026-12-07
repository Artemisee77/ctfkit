"""Corrupted Binary & Media Header Repair CLI module (`filefix`)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from cli.core.reporter import (
    export_file_fix_markdown,
    export_json,
    render_file_fix_terminal,
)
from cli.core.runner import EngineError, run_engine_json


def register_subcommand(subparsers: argparse._SubParsersAction) -> None:
    """Attach the `fix` command to the root CLI parser."""
    p_fix = subparsers.add_parser(
        "fix",
        help="Inspect and repair corrupted binary/media headers (PNG, JPEG, ZIP, PDF, GIF, ELF)",
    )
    p_fix.add_argument("target", help="Path to corrupted file")
    p_fix.add_argument(
        "--inspect",
        action="store_true",
        help="Diagnose issues only without writing a repaired file",
    )
    p_fix.add_argument(
        "-o",
        "--out",
        help="Custom output path for repaired file (default: <name>_fixed.<ext>)",
    )
    p_fix.add_argument("--out-json", help="Export structured JSON report to file")
    p_fix.add_argument("--out-md", help="Export Markdown forensics report to file")
    p_fix.set_defaults(func=_cmd_fix)


def _cmd_fix(args: argparse.Namespace) -> int:
    in_path = Path(args.target).expanduser().resolve()
    if args.inspect:
        engine_args = ["inspect", str(in_path)]
    else:
        engine_args = ["repair"]
        if args.out:
            engine_args.extend(["--out", str(Path(args.out).expanduser().resolve())])
        engine_args.append(str(in_path))

    try:
        report = run_engine_json("file-fix", engine_args)
    except EngineError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    render_file_fix_terminal(report)
    if args.out_json:
        saved = export_json(report, args.out_json)
        print(f"Saved JSON report: {saved}")
    if args.out_md:
        saved = export_file_fix_markdown(report, args.out_md)
        print(f"Saved Markdown report: {saved}")
    return 0
