#!/usr/bin/env python3
"""ctfkit — Modular cybersecurity & CTF automation CLI."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from cli.core.menu import run_interactive_menu
from cli.modules import file_fix, hash_audit, osint, stego_kit

_OSINT_SUBCOMMANDS = {"username", "domain", "meta", "sites", "-h", "--help"}
_DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}$"
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ctfkit",
        description="Modular cybersecurity & CTF automation toolkit",
    )
    parser.add_argument("--version", action="version", version="ctfkit 0.1.0")
    subparsers = parser.add_subparsers(dest="module", required=True)

    osint.register_subcommand(subparsers)
    hash_audit.register_subcommand(subparsers)
    file_fix.register_subcommand(subparsers)
    stego_kit.register_subcommand(subparsers)
    return parser


def _looks_like_domain(value: str) -> bool:
    v = value.strip()
    if v.startswith(("http://", "https://")):
        return True
    host = v.split("/", 1)[0].split(":", 1)[0].rstrip(".")
    return bool(_DOMAIN_RE.match(host))


def normalize_argv(argv: list[str]) -> list[str]:
    """Expand shorthand invocations like `osint <domain>`, `osint <file>`, or `osint <handle>`."""
    if len(argv) >= 2 and argv[0] == "osint":
        target = argv[1]
        if target not in _OSINT_SUBCOMMANDS and not target.startswith("-"):
            if Path(target).exists():
                return ["osint", "meta", *argv[1:]]
            if _looks_like_domain(target):
                return ["osint", "domain", *argv[1:]]
            return ["osint", "username", *argv[1:]]
    return argv


def _print_osint_quick_help() -> None:
    print(
        "ctfkit osint — Quick Usage:\n"
        "  osint <domain_or_url> [options]   Passive domain & web security recon\n"
        "  osint <username> [options]        Check public social footprint\n"
        "  osint <file_or_dir> [options]     Extract EXIF/GPS/PNG/PDF metadata\n"
        "  osint sites [--category ...]      List configured platforms\n\n"
        "Examples:\n"
        "  osint example.com --out-md output/example.md\n"
        "  osint Artemisee77 --category developer\n"
        "  osint ./photo.jpg\n"
        "  osint domain -h                   Show all domain options\n"
        "  osint username -h                 Show all username options\n"
        "  osint meta -h                     Show all metadata options"
    )


def _print_hash_quick_help() -> None:
    print(
        "ctfkit hash-audit — Quick Usage:\n"
        "  hashaudit '<hash_string>' [options]   Identify & audit a single hash string\n"
        "  hashaudit <hashes_file> [options]     Batch-audit hashes from a text file\n\n"
        "Examples:\n"
        "  hashaudit 5d41402abc4b2a76b9719d911017c592\n"
        "  hashaudit '$2b$12$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy'\n"
        "  hashaudit ./hashes.txt --out-md output/hash_audit.md\n\n"
        "Tip: Wrap hashes containing '$' in single quotes ('...') so bash does not expand variables."
    )


def _print_fix_quick_help() -> None:
    print(
        "ctfkit file-fix — Quick Usage:\n"
        "  filefix <corrupted_file> [options]       Diagnose & repair into <name>_fixed.<ext>\n"
        "  filefix <corrupted_file> --inspect       Check header/CRC corruption without writing\n\n"
        "Supported Formats:\n"
        "  PNG (8-byte magic, IHDR width/height CRC32 recovery, chunk CRCs, missing IEND)\n"
        "  JPEG (SOI/APP0/APP1 header, missing EOI), ZIP, PDF, GIF, ELF\n\n"
        "Examples:\n"
        "  filefix ./broken_chall.png\n"
        "  filefix ./broken.jpg -o ./restored.jpg --out-md output/fix_report.md\n"
        "  filefix ./mystery.bin --inspect"
    )


def _print_stego_quick_help() -> None:
    print(
        "ctfkit stego-kit — Quick Usage:\n"
        "  stegokit <image_or_file> [options]       Scan trailing EOF data, embedded files, and LSB\n"
        "  stegokit <image_or_file> --extract       Extract carved files & trailing bytes to <stem>_carved/\n\n"
        "Examples:\n"
        "  stegokit ./chall.png\n"
        "  stegokit ./chall.png --extract --out-md output/stego.md\n"
        "  stegokit ./chall.bmp --pattern 'MYCTF\\{[^}]+\\}'"
    )


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if not raw_argv or raw_argv == ["menu"]:
        return run_interactive_menu(main)
    if raw_argv == ["osint"]:
        _print_osint_quick_help()
        return 0
    if raw_argv == ["hash"]:
        _print_hash_quick_help()
        return 0
    if raw_argv == ["fix"]:
        _print_fix_quick_help()
        return 0
    if raw_argv == ["stego"]:
        _print_stego_quick_help()
        return 0

    normalized = normalize_argv(raw_argv)
    parser = build_parser()
    args = parser.parse_args(normalized)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
