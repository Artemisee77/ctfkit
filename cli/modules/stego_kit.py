"""Steganography & Embedded File Carving CLI module (`stegokit`)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from cli.core.reporter import (
    export_json,
    export_stego_markdown,
    render_stego_terminal,
)
from cli.core.runner import EngineError, run_engine_json


def register_subcommand(subparsers: argparse._SubParsersAction) -> None:
    """Attach the `stego` command to the root CLI parser."""
    p_stego = subparsers.add_parser(
        "stego",
        help="Analyze PNG/JPEG/BMP for LSB stego, trailing EOF data, and embedded files",
    )
    p_stego.add_argument("target", help="Path to image or binary file")
    p_stego.add_argument(
        "--extract",
        action="store_true",
        help="Extract trailing bytes and carved embedded files to <stem>_carved/",
    )
    p_stego.add_argument("--out-dir", help="Custom output directory for carved files")
    p_stego.add_argument("--pattern", help="Custom regex pattern for flag highlighting")
    p_stego.add_argument("--out-json", help="Export structured JSON report to file")
    p_stego.add_argument("--out-md", help="Export Markdown stego report to file")
    p_stego.set_defaults(func=_cmd_stego)


def _cmd_stego(args: argparse.Namespace) -> int:
    in_path = Path(args.target).expanduser().resolve()
    engine_args = ["scan"]
    if args.extract:
        engine_args.append("--extract")
    if args.out_dir:
        engine_args.extend(["--out-dir", str(Path(args.out_dir).expanduser().resolve())])
    if args.pattern:
        engine_args.extend(["--pattern", args.pattern])
    engine_args.append(str(in_path))

    try:
        report = run_engine_json("stego-kit", engine_args)
    except EngineError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    render_stego_terminal(report)
    if args.out_json:
        saved = export_json(report, args.out_json)
        print(f"Saved JSON report: {saved}")
    if args.out_md:
        saved = export_stego_markdown(report, args.out_md)
        print(f"Saved Markdown report: {saved}")
    return 0
