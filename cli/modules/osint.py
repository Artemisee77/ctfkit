"""OSINT CLI subcommands backed by the Go osint-scout engine."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from cli.core.reporter import (
    export_domain_batch_markdown,
    export_json,
    export_markdown,
    render_domain_batch_terminal,
    render_osint_terminal,
    render_sites_terminal,
)
from cli.core.runner import EngineError, run_engine_json


def register_subcommand(subparsers: argparse._SubParsersAction) -> None:
    """Attach the `osint` command group to the root CLI parser."""
    osint_parser = subparsers.add_parser(
        "osint",
        help="Public & passive OSINT reconnaissance (username footprint & file metadata)",
    )
    osint_sub = osint_parser.add_subparsers(dest="osint_cmd", required=True)

    # osint username
    p_user = osint_sub.add_parser("username", help="Check public social footprint for a username")
    p_user.add_argument("handle", help="Target username / handle")
    p_user.add_argument("--sites", help="Custom path to sites.yaml")
    p_user.add_argument("--category", default="all", help="Filter category (all, developer, social, forum, media, gaming, package)")
    p_user.add_argument("--workers", type=int, default=8, help="Concurrent worker count (default: 8)")
    p_user.add_argument("--timeout", default="8s", help="Per-request timeout (default: 8s)")
    p_user.add_argument("--show-all", action="store_true", help="Include not_found and error rows in terminal table")
    p_user.add_argument("--out-json", help="Export raw structured JSON report to file")
    p_user.add_argument("--out-md", help="Export Markdown + Mermaid report to file")
    p_user.set_defaults(func=_cmd_username)

    # osint domain
    p_dom = osint_sub.add_parser("domain", help="Passive domain recon (single domain or batch --file)")
    p_dom.add_argument("target", nargs="?", help="Target domain/URL (e.g. example.com) or omit when using --file")
    p_dom.add_argument("-f", "--file", help="Path to a text file with one domain per line for batch passive audit")
    p_dom.add_argument("--timeout", default="10s", help="Per-check timeout (default: 10s)")
    p_dom.add_argument("--no-subdomains", action="store_true", help="Skip crt.sh passive subdomain lookup")
    p_dom.add_argument("--show-all", action="store_true", help="Include not_found and error rows in terminal table")
    p_dom.add_argument("--out-json", help="Export raw structured JSON report to file")
    p_dom.add_argument("--out-md", help="Export Markdown + Mermaid report to file")
    p_dom.set_defaults(func=_cmd_domain)

    # osint meta
    p_meta = osint_sub.add_parser("meta", help="Extract EXIF/GPS/PNG/PDF metadata from a file or directory")
    p_meta.add_argument("target", help="File or directory path")
    p_meta.add_argument("-r", "--recursive", action="store_true", help="Scan directories recursively")
    p_meta.add_argument("--out-json", help="Export raw structured JSON report to file")
    p_meta.add_argument("--out-md", help="Export Markdown + Mermaid report to file")
    p_meta.set_defaults(func=_cmd_meta)

    # osint sites
    p_sites = osint_sub.add_parser("sites", help="List configured OSINT target platforms")
    p_sites.add_argument("--sites", help="Custom path to sites.yaml")
    p_sites.add_argument("--category", default="all", help="Filter category")
    p_sites.set_defaults(func=_cmd_sites)


def _cmd_username(args: argparse.Namespace) -> int:
    engine_args = [
        "username",
        "--workers", str(args.workers),
        "--timeout", args.timeout,
        "--category", args.category,
    ]
    if args.sites:
        engine_args.extend(["--sites", args.sites])
    engine_args.append(args.handle)

    try:
        report = run_engine_json("osint-scout", engine_args)
    except EngineError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    render_osint_terminal(report, show_all=args.show_all)
    _handle_exports(report, args.out_json, args.out_md)
    return 0


def _cmd_domain(args: argparse.Namespace) -> int:
    batch_file = args.file
    if not batch_file and args.target and Path(args.target).expanduser().is_file():
        batch_file = args.target

    if batch_file:
        return _cmd_domain_batch(Path(batch_file).expanduser().resolve(), args)

    if not args.target:
        print("Error: provide a domain/URL or --file <domains.txt>", file=sys.stderr)
        return 2

    engine_args = ["domain", "--timeout", args.timeout]
    if args.no_subdomains:
        engine_args.append("--no-subdomains")
    engine_args.append(args.target)

    try:
        report = run_engine_json("osint-scout", engine_args)
    except EngineError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    render_osint_terminal(report, show_all=True if not args.show_all else True)
    _handle_exports(report, args.out_json, args.out_md)
    return 0


def _cmd_domain_batch(file_path: Path, args: argparse.Namespace) -> int:
    if not file_path.is_file():
        print(f"Error: batch file not found: {file_path}", file=sys.stderr)
        return 1

    domains = [
        line.strip()
        for line in file_path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if not domains:
        print(f"Error: no domains found in {file_path}", file=sys.stderr)
        return 1

    reports: list[dict] = []
    for dom in domains:
        engine_args = ["domain", "--timeout", args.timeout]
        if args.no_subdomains:
            engine_args.append("--no-subdomains")
        engine_args.append(dom)
        try:
            reports.append(run_engine_json("osint-scout", engine_args))
        except EngineError as exc:
            reports.append({
                "tool": "osint-scout",
                "mode": "domain",
                "seed": dom,
                "findings": [],
                "pivots": [],
                "errors": [str(exc)],
            })

    render_domain_batch_terminal(reports)
    if args.out_json:
        saved = export_json({"mode": "domain_batch", "total": len(reports), "reports": reports}, args.out_json)
        print(f"Saved JSON batch report: {saved}")
    if args.out_md:
        saved = export_domain_batch_markdown(reports, args.out_md)
        print(f"Saved Markdown batch report: {saved}")
    return 0


def _cmd_meta(args: argparse.Namespace) -> int:
    engine_args = ["meta"]
    if args.recursive:
        engine_args.append("--recursive")
    engine_args.append(str(Path(args.target).expanduser().resolve()))

    try:
        report = run_engine_json("osint-scout", engine_args)
    except EngineError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    render_osint_terminal(report, show_all=True)
    _handle_exports(report, args.out_json, args.out_md)
    return 0


def _cmd_sites(args: argparse.Namespace) -> int:
    engine_args = ["sites", "--category", args.category]
    if args.sites:
        engine_args.extend(["--sites", args.sites])

    try:
        payload = run_engine_json("osint-scout", engine_args)
    except EngineError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    render_sites_terminal(payload)
    return 0


def _handle_exports(report: dict, out_json: str | None, out_md: str | None) -> None:
    if out_json:
        saved = export_json(report, out_json)
        print(f"Saved JSON report: {saved}")
    if out_md:
        saved = export_markdown(report, out_md)
        print(f"Saved Markdown report: {saved}")
