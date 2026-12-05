#!/usr/bin/env python3
"""ctfkit — Modular cybersecurity & CTF automation CLI."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from cli.modules import osint

_OSINT_SUBCOMMANDS = {"username", "meta", "sites", "-h", "--help"}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ctfkit",
        description="Modular cybersecurity & CTF automation toolkit",
    )
    parser.add_argument("--version", action="version", version="ctfkit 0.1.0")
    subparsers = parser.add_subparsers(dest="module", required=True)

    osint.register_subcommand(subparsers)
    return parser


def normalize_argv(argv: list[str]) -> list[str]:
    """Expand shorthand invocations like `osint <handle>` or `osint <file>`."""
    if len(argv) >= 2 and argv[0] == "osint":
        target = argv[1]
        if target not in _OSINT_SUBCOMMANDS and not target.startswith("-"):
            if Path(target).exists():
                return ["osint", "meta", *argv[1:]]
            return ["osint", "username", *argv[1:]]
    return argv


def _print_osint_quick_help() -> None:
    print(
        "ctfkit osint — Quick Usage:\n"
        "  osint <username> [options]        Check public social footprint\n"
        "  osint <file_or_dir> [options]     Extract EXIF/GPS/PNG/PDF metadata\n"
        "  osint sites [--category ...]      List configured platforms\n\n"
        "Examples:\n"
        "  osint Artemisee77\n"
        "  osint Artemisee77 --category developer --out-md output/report.md\n"
        "  osint ./photo.jpg\n"
        "  osint username -h                 Show all username options\n"
        "  osint meta -h                     Show all metadata options"
    )


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv == ["osint"]:
        _print_osint_quick_help()
        return 0

    normalized = normalize_argv(raw_argv)
    parser = build_parser()
    args = parser.parse_args(normalized)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
