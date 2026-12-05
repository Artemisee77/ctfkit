#!/usr/bin/env python3
"""ctfkit — Modular cybersecurity & CTF automation CLI."""

from __future__ import annotations

import argparse
import sys

from cli.modules import osint


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ctfkit",
        description="Modular cybersecurity & CTF automation toolkit",
    )
    parser.add_argument("--version", action="version", version="ctfkit 0.1.0")
    subparsers = parser.add_subparsers(dest="module", required=True)

    osint.register_subcommand(subparsers)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
