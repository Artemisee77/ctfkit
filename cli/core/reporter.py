"""Terminal (Rich), JSON, and Markdown + Mermaid report formatters for ctfkit."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    HAS_RICH = True
except ImportError:  # pragma: no cover
    HAS_RICH = False


def render_osint_terminal(report: dict[str, Any], show_all: bool = False) -> None:
    """Render an osint-scout ScanReport to the terminal."""
    findings = report.get("findings") or []
    found = [f for f in findings if f.get("status") == "found"]
    pivots = report.get("pivots") or []
    manual_links = report.get("manual_links") or []

    if not HAS_RICH:
        print(f"[{report.get('tool')}] mode={report.get('mode')} seed={report.get('seed')}")
        print(f"Found: {len(found)}/{len(findings)} | Pivots: {len(pivots)} | {report.get('duration_ms', 0)} ms")
        for f in (findings if show_all else found):
            print(f"  - [{f.get('status')}] {f.get('source')} ({f.get('confidence', '-')}) -> {f.get('url_or_path')}")
        return

    console = Console()
    header = (
        f"[bold cyan]Mode:[/bold cyan] {report.get('mode')}   "
        f"[bold cyan]Seed:[/bold cyan] {report.get('seed')}   "
        f"[bold cyan]Found:[/bold cyan] [green]{len(found)}[/green]/{len(findings)}   "
        f"[bold cyan]Pivots:[/bold cyan] [yellow]{len(pivots)}[/yellow]   "
        f"[bold cyan]Time:[/bold cyan] {report.get('duration_ms', 0)} ms"
    )
    console.print(Panel(header, title="[bold]ctfkit :: osint-scout[/bold]", expand=False))

    display_rows = findings if show_all else found
    table = Table(title="Findings", show_lines=False)
    table.add_column("Source", style="bold cyan", no_wrap=True)
    table.add_column("Category", style="magenta")
    table.add_column("Status")
    table.add_column("Conf.")
    table.add_column("URL / Path", style="blue")
    table.add_column("Key Metadata")

    for item in display_rows:
        status = item.get("status", "")
        status_fmt = {
            "found": "[green]found[/green]",
            "not_found": "[dim]not_found[/dim]",
            "error": "[red]error[/red]",
        }.get(status, status)

        meta_summary = _summarize_metadata(item.get("metadata") or {})
        table.add_row(
            str(item.get("source", "")),
            str(item.get("category", "")),
            status_fmt,
            str(item.get("confidence") or "-"),
            str(item.get("url_or_path", "")),
            meta_summary,
        )

    console.print(table)

    if pivots:
        ptable = Table(title="Auto-Pivot Entities", show_lines=False)
        ptable.add_column("Type", style="bold yellow", no_wrap=True)
        ptable.add_column("Value", style="green")
        ptable.add_column("Discovered From", style="cyan")
        ptable.add_column("Extra")
        for p in pivots:
            extra_str = ", ".join(f"{k}={v}" for k, v in (p.get("extra") or {}).items())
            ptable.add_row(
                str(p.get("type", "")),
                str(p.get("value", "")),
                str(p.get("from_source", "")),
                extra_str,
            )
        console.print(ptable)

    if manual_links:
        lines = [f"- [bold]{m.get('name')}[/bold]: {m.get('url')}" for m in manual_links]
        console.print(
            Panel(
                "\n".join(lines),
                title="[bold]Manual Pivot Links (Tier 3 — Login-Walled)[/bold]",
                expand=False,
            )
        )


def render_sites_terminal(payload: dict[str, Any]) -> None:
    """Render configured sites list to the terminal."""
    sites = payload.get("sites") or []
    manual = payload.get("manual_pivot_sites") or []

    if not HAS_RICH:
        for s in sites:
            print(f"{s.get('name')} [{s.get('category')}] ({s.get('method')}) -> {s.get('url')}")
        return

    console = Console()
    table = Table(title=f"Configured OSINT Sites ({len(sites)} active, {len(manual)} manual pivot)")
    table.add_column("Name", style="bold cyan")
    table.add_column("Category", style="magenta")
    table.add_column("Method", style="yellow")
    table.add_column("URL Template", style="blue")

    for s in sites:
        table.add_row(
            str(s.get("name", "")),
            str(s.get("category", "")),
            str(s.get("method", "")),
            str(s.get("url", "")),
        )
    console.print(table)


def export_json(report: dict[str, Any], out_path: str | Path) -> Path:
    """Write report dictionary as pretty-printed JSON."""
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def build_mermaid_graph(report: dict[str, Any]) -> str:
    """Build a valid Mermaid flowchart LR graph from report edges."""
    edges = report.get("edges") or []
    if not edges:
        seed = _escape_mermaid_label(str(report.get("seed", "target")))
        return f'flowchart LR\n    n0["{seed}"]\n'

    node_ids: dict[str, str] = {}

    def get_id(raw: str) -> str:
        if raw not in node_ids:
            node_ids[raw] = f"n{len(node_ids)}"
        return node_ids[raw]

    lines = ["flowchart LR"]
    defined: set[str] = set()

    for edge in edges:
        src = str(edge.get("from", ""))
        dst = str(edge.get("to", ""))
        rel = _escape_mermaid_label(str(edge.get("relation", "related")))
        if not src or not dst:
            continue
        src_id = get_id(src)
        dst_id = get_id(dst)
        if src_id not in defined:
            lines.append(f'    {src_id}["{_escape_mermaid_label(src)}"]')
            defined.add(src_id)
        if dst_id not in defined:
            lines.append(f'    {dst_id}["{_escape_mermaid_label(dst)}"]')
            defined.add(dst_id)
        lines.append(f"    {src_id} -->|{rel}| {dst_id}")

    return "\n".join(lines) + "\n"


def render_markdown_report(report: dict[str, Any]) -> str:
    """Generate a full Markdown investigation report with an embedded Mermaid graph."""
    findings = report.get("findings") or []
    found = [f for f in findings if f.get("status") == "found"]
    pivots = report.get("pivots") or []
    manual_links = report.get("manual_links") or []

    lines = [
        f"# OSINT Report — `{report.get('seed', '')}`",
        "",
        f"- **Tool:** `{report.get('tool', 'osint-scout')}` v{report.get('version', '0.1.0')}",
        f"- **Mode:** `{report.get('mode', '')}`",
        f"- **Started At:** `{report.get('started_at', '')}`",
        f"- **Duration:** `{report.get('duration_ms', 0)} ms`",
        f"- **Findings:** {len(found)} found / {len(findings)} checked",
        f"- **Auto-Pivots:** {len(pivots)}",
        "",
        "## Findings",
        "",
    ]

    if not found:
        lines.append("_No confirmed public findings._")
    else:
        lines.extend([
            "| Source | Category | Confidence | URL / Path | Metadata |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ])
        for item in found:
            meta_str = _escape_md_cell(_summarize_metadata(item.get("metadata") or {}, max_len=140))
            url_or_path = _escape_md_cell(str(item.get("url_or_path", "")))
            lines.append(
                f"| `{item.get('source', '')}` | {item.get('category', '')} | "
                f"{item.get('confidence', '-')} | {url_or_path} | {meta_str} |"
            )

    lines.extend(["", "## Auto-Pivot Entities", ""])
    if not pivots:
        lines.append("_No additional pivot entities extracted._")
    else:
        lines.extend([
            "| Type | Value | Source | Extra |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for p in pivots:
            extra_str = _escape_md_cell(
                ", ".join(f"{k}: {v}" for k, v in (p.get("extra") or {}).items())
            )
            lines.append(
                f"| `{p.get('type', '')}` | `{_escape_md_cell(str(p.get('value', '')))}` | "
                f"{p.get('from_source', '')} | {extra_str} |"
            )

    lines.extend([
        "",
        "## Relationship Graph",
        "",
        "```mermaid",
        build_mermaid_graph(report).rstrip(),
        "```",
    ])

    if manual_links:
        lines.extend([
            "",
            "## Manual Pivot Links (Tier 3 — Login-Walled)",
            "",
            "_Not probed automatically; open manually if within authorized investigation scope:_",
            "",
        ])
        for m in manual_links:
            lines.append(f"- **{m.get('name', '')}** ({m.get('category', '')}): {m.get('url', '')}")

    lines.append("")
    return "\n".join(lines)


def export_markdown(report: dict[str, Any], out_path: str | Path) -> Path:
    """Write Markdown + Mermaid report to disk."""
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_markdown_report(report), encoding="utf-8")
    return path


def _format_meta_val(v: Any) -> str:
    if isinstance(v, list):
        items = [str(x) for x in v[:5]]
        suffix = f" (+{len(v) - 5} more)" if len(v) > 5 else ""
        return ", ".join(items) + suffix
    return str(v)


def _summarize_metadata(meta: dict[str, Any], max_len: int = 110) -> str:
    priority = [
        # Domain recon fields
        "ips", "spf", "dmarc", "security_score", "server", "powered_by",
        "missing_headers", "issuer", "not_after", "days_remaining",
        "subdomains_count", "subdomains", "registrar", "created_at", "expires_at",
        "robots_txt", "disallow_paths", "security_txt", "security_contact",
        # Username & file metadata fields
        "display_name", "bio", "website", "location",
        "camera_make", "camera_model", "gps_coords",
        "author", "artist", "creator", "software",
        "jpeg_comment", "png_comment", "png_author",
    ]
    skip = {
        "avatar", "md5", "sha256", "size_bytes", "mime_type", "format",
        "present_headers", "security_issues", "san", "txt_count", "final_url",
    }
    parts: list[str] = []
    seen: set[str] = set()

    for k in priority:
        if k in meta and meta[k] not in (None, "", []):
            parts.append(f"{k}={_format_meta_val(meta[k])}")
            seen.add(k)

    for k, v in meta.items():
        if k in seen or k in skip:
            continue
        if v not in (None, "", []):
            parts.append(f"{k}={_format_meta_val(v)}")

    text = "; ".join(parts)
    if len(text) > max_len:
        return text[: max_len - 3] + "..."
    return text or "-"


def _escape_mermaid_label(text: str) -> str:
    cleaned = re.sub(r'["\r\n]+', " ", text)
    return cleaned.strip()


def _escape_md_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")
