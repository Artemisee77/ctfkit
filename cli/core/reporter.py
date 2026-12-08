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


def render_hash_audit_terminal(report: dict[str, Any]) -> None:
    """Render a hash-audit AuditReport to the terminal."""
    items = report.get("items") or []
    summary = report.get("summary") or {}

    if not HAS_RICH:
        print(f"[hash-audit] total={report.get('total', 0)} summary={summary}")
        for it in items:
            print(
                f"  - {it.get('input_preview')} -> {it.get('primary_algorithm')} "
                f"[{it.get('rating')}] salted={it.get('salted')}"
            )
        return

    console = Console()
    header = (
        f"[bold cyan]Total:[/bold cyan] {report.get('total', 0)}   "
        f"[bold green]Strong:[/bold green] {summary.get('STRONG', 0)}   "
        f"[bold blue]Acceptable:[/bold blue] {summary.get('ACCEPTABLE', 0)}   "
        f"[bold yellow]Weak:[/bold yellow] {summary.get('WEAK', 0)}   "
        f"[bold red]Critical:[/bold red] {summary.get('CRITICAL', 0)}   "
        f"[dim]Unknown:[/dim] {summary.get('UNKNOWN', 0)}"
    )
    console.print(Panel(header, title="[bold]ctfkit :: hash-audit (OWASP Policy)[/bold]", expand=False))

    table = Table(title="Hash Identification & Storage Audit", show_lines=True)
    table.add_column("Sample", style="cyan", no_wrap=True)
    table.add_column("Algorithm / Candidates", style="magenta")
    table.add_column("Salted", justify="center")
    table.add_column("Rating", justify="center")
    table.add_column("Audit Notes & OWASP Recommendation")

    rating_styles = {
        "STRONG": "[bold green]STRONG[/bold green]",
        "ACCEPTABLE": "[bold cyan]ACCEPTABLE[/bold cyan]",
        "WEAK": "[bold yellow]WEAK[/bold yellow]",
        "CRITICAL": "[bold red]CRITICAL[/bold red]",
        "UNKNOWN": "[dim]UNKNOWN[/dim]",
    }

    for it in items:
        primary = str(it.get("primary_algorithm", ""))
        cands = [c for c in (it.get("candidates") or []) if c.lower() not in primary.lower()]
        algo_col = primary if not cands else f"{primary}\n[dim]alt: {', '.join(cands)}[/dim]"

        salted_col = "[green]yes[/green]" if it.get("salted") else "[red]no[/red]"
        raw_rating = str(it.get("rating", "UNKNOWN"))
        rating_col = rating_styles.get(raw_rating, raw_rating)

        findings = "; ".join(it.get("findings") or [])
        rec = str(it.get("recommendation", ""))
        notes = f"{findings}\n[dim]-> {rec}[/dim]" if rec else findings

        table.add_row(
            str(it.get("input_preview", "")),
            algo_col,
            salted_col,
            rating_col,
            notes,
        )

    console.print(table)


def render_hash_audit_markdown(report: dict[str, Any]) -> str:
    """Build a Markdown report for hash-audit results."""
    summary = report.get("summary") or {}
    items = report.get("items") or []

    lines = [
        "# Hash Identification & OWASP Storage Audit Report",
        "",
        f"- **Tool:** `{report.get('tool', 'hash-audit')}` v{report.get('version', '0.1.0')}",
        f"- **Generated At:** `{report.get('started_at', '')}`",
        f"- **Total Samples:** {report.get('total', 0)}",
        (
            f"- **Posture Breakdown:** "
            f"STRONG: `{summary.get('STRONG', 0)}` | "
            f"ACCEPTABLE: `{summary.get('ACCEPTABLE', 0)}` | "
            f"WEAK: `{summary.get('WEAK', 0)}` | "
            f"CRITICAL: `{summary.get('CRITICAL', 0)}` | "
            f"UNKNOWN: `{summary.get('UNKNOWN', 0)}`"
        ),
        "",
        "## Findings",
        "",
    ]

    if not items:
        lines.append("_No hash samples analyzed._")
    else:
        lines.extend([
            "| Sample | Algorithm | Candidates | Salted | Rating | Findings | Recommendation |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ])
        for it in items:
            cands = ", ".join(it.get("candidates") or []) or "-"
            findings = "; ".join(it.get("findings") or [])
            lines.append(
                f"| `{_escape_md_cell(str(it.get('input_preview', '')))}` | "
                f"**{_escape_md_cell(str(it.get('primary_algorithm', '')))}** | "
                f"{_escape_md_cell(cands)} | "
                f"{'yes' if it.get('salted') else 'no'} | "
                f"**{it.get('rating', 'UNKNOWN')}** | "
                f"{_escape_md_cell(findings)} | "
                f"{_escape_md_cell(str(it.get('recommendation', '')))} |"
            )

    lines.append("")
    return "\n".join(lines)


def export_hash_audit_markdown(report: dict[str, Any], out_path: str | Path) -> Path:
    """Write Markdown hash audit report to disk."""
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_hash_audit_markdown(report), encoding="utf-8")
    return path


def render_file_fix_terminal(report: dict[str, Any]) -> None:
    """Render a file-fix FixReport to the terminal."""
    status = str(report.get("status", ""))
    fmt = str(report.get("detected_format", "unknown")).upper()
    issues = report.get("issues") or []
    actions = report.get("actions") or []
    notes = report.get("notes") or []

    if not HAS_RICH:
        print(f"[file-fix] status={status} format={fmt} input={report.get('input_path')}")
        for iss in issues:
            print(f"  ! issue: {iss}")
        for act in actions:
            print(f"  + action: {act}")
        if report.get("output_path"):
            print(f"  => saved: {report.get('output_path')}")
        return

    status_fmt = {
        "repaired": "[bold green]REPAIRED[/bold green]",
        "healthy": "[bold green]HEALTHY[/bold green]",
        "corrupted": "[bold yellow]CORRUPTED[/bold yellow]",
        "unrecoverable": "[bold red]UNRECOVERABLE[/bold red]",
    }.get(status, status)

    console = Console()
    header = (
        f"[bold cyan]Format:[/bold cyan] {fmt}   "
        f"[bold cyan]Status:[/bold cyan] {status_fmt}   "
        f"[bold cyan]Issues:[/bold cyan] {len(issues)}   "
        f"[bold cyan]Time:[/bold cyan] {report.get('duration_ms', 0)} ms"
    )
    console.print(Panel(header, title="[bold]ctfkit :: file-fix (Binary & Media Repair)[/bold]", expand=False))

    meta_table = Table(show_header=False, box=None, padding=(0, 2))
    meta_table.add_column("Key", style="bold cyan")
    meta_table.add_column("Value")
    meta_table.add_row("Input File", str(report.get("input_path", "")))
    meta_table.add_row("Original Size", f"{report.get('original_size', 0)} bytes")
    meta_table.add_row("Original SHA256", str(report.get("original_sha256", "")))
    if report.get("output_path"):
        meta_table.add_row("Repaired File", f"[bold green]{report.get('output_path')}[/bold green]")
        meta_table.add_row("Repaired Size", f"{report.get('repaired_size', 0)} bytes")
        meta_table.add_row("Repaired SHA256", str(report.get("repaired_sha256", "")))
    console.print(meta_table)

    if issues or actions:
        table = Table(title="Diagnosis & Repair Actions", show_lines=True)
        table.add_column("Type", no_wrap=True)
        table.add_column("Description")
        for iss in issues:
            table.add_row("[yellow]Issue[/yellow]", iss)
        for act in actions:
            table.add_row("[green]Fixed[/green]", act)
        console.print(table)

    if notes:
        console.print(
            Panel(
                "\n".join(f"- {n}" for n in notes),
                title="[bold yellow]Forensic Notes[/bold yellow]",
                expand=False,
            )
        )


def render_file_fix_markdown(report: dict[str, Any]) -> str:
    """Build a Markdown forensics report for file-fix."""
    issues = report.get("issues") or []
    actions = report.get("actions") or []
    notes = report.get("notes") or []

    lines = [
        f"# File Forensics & Repair Report — `{Path(str(report.get('input_path', 'file'))).name}`",
        "",
        f"- **Tool:** `{report.get('tool', 'file-fix')}` v{report.get('version', '0.1.0')}",
        f"- **Detected Format:** `{str(report.get('detected_format', 'unknown')).upper()}`",
        f"- **Status:** **{str(report.get('status', '')).upper()}**",
        f"- **Input Path:** `{report.get('input_path', '')}` ({report.get('original_size', 0)} bytes)",
        f"- **Original SHA-256:** `{report.get('original_sha256', '')}`",
    ]
    if report.get("output_path"):
        lines.extend([
            f"- **Repaired Output:** `{report.get('output_path')}` ({report.get('repaired_size', 0)} bytes)",
            f"- **Repaired SHA-256:** `{report.get('repaired_sha256', '')}`",
        ])

    lines.extend(["", "## Detected Issues", ""])
    if not issues:
        lines.append("_No structural corruption detected._")
    else:
        for iss in issues:
            lines.append(f"- {iss}")

    lines.extend(["", "## Repair Actions Applied", ""])
    if not actions:
        lines.append("_No modifications written._")
    else:
        for act in actions:
            lines.append(f"- {act}")

    if notes:
        lines.extend(["", "## Forensic Notes", ""])
        for n in notes:
            lines.append(f"- {n}")

    lines.append("")
    return "\n".join(lines)


def export_file_fix_markdown(report: dict[str, Any], out_path: str | Path) -> Path:
    """Write Markdown file-fix report to disk."""
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_file_fix_markdown(report), encoding="utf-8")
    return path


def render_stego_terminal(report: dict[str, Any]) -> None:
    """Render a stego-kit StegoReport to the terminal."""
    findings = report.get("findings") or []
    flags = report.get("flag_matches") or []
    fmt = str(report.get("format", "binary")).upper()

    if not HAS_RICH:
        print(
            f"[stego-kit] format={fmt} trailing={report.get('trailing_bytes', 0)}B "
            f"carved={report.get('carved_count', 0)} lsb={report.get('lsb_hits', 0)}"
        )
        for f in findings:
            print(f"  - [{f.get('technique')}] {f.get('location')}: {f.get('preview')}")
        for fm in flags:
            print(f"  * FLAG MATCH: {fm.get('match')} ({fm.get('technique')} @ {fm.get('location')})")
        return

    console = Console()
    header = (
        f"[bold cyan]Format:[/bold cyan] {fmt}   "
        f"[bold cyan]Trailing:[/bold cyan] {report.get('trailing_bytes', 0)} B   "
        f"[bold cyan]Carved:[/bold cyan] [yellow]{report.get('carved_count', 0)}[/yellow]   "
        f"[bold cyan]LSB Hits:[/bold cyan] [green]{report.get('lsb_hits', 0)}[/green]   "
        f"[bold cyan]Time:[/bold cyan] {report.get('duration_ms', 0)} ms"
    )
    console.print(Panel(header, title="[bold]ctfkit :: stego-kit (Stego & File Carving)[/bold]", expand=False))

    if flags:
        flag_lines = [
            f"[bold green]{fm.get('match')}[/bold green]  [dim]({fm.get('technique')} @ {fm.get('location')})[/dim]"
            for fm in flags
        ]
        console.print(Panel("\n".join(flag_lines), title="[bold green]Flag Matches[/bold green]", expand=False))

    if not findings:
        console.print("[dim]No trailing data, embedded files, or readable LSB messages detected.[/dim]")
        return

    table = Table(title="Stego & Carving Findings", show_lines=True)
    table.add_column("Technique", style="bold magenta", no_wrap=True)
    table.add_column("Location / Channel", style="cyan", no_wrap=True)
    table.add_column("Size", justify="right")
    table.add_column("Finding / Preview")

    for item in findings:
        size_str = f"{item.get('size_bytes', 0)} B" if item.get("size_bytes") else "-"
        preview = str(item.get("preview", ""))
        if item.get("extracted_path") and str(item.get("extracted_path")) not in preview:
            preview = f"{preview}\n[green]extracted -> {item.get('extracted_path')}[/green]"
        table.add_row(
            str(item.get("technique", "")),
            str(item.get("location", "")),
            size_str,
            preview,
        )
    console.print(table)


def render_stego_markdown(report: dict[str, Any]) -> str:
    """Build a Markdown steganography & carving report."""
    findings = report.get("findings") or []
    flags = report.get("flag_matches") or []

    lines = [
        f"# Steganography & File Carving Report — `{Path(str(report.get('input_path', 'file'))).name}`",
        "",
        f"- **Tool:** `{report.get('tool', 'stego-kit')}` v{report.get('version', '0.1.0')}",
        f"- **Format:** `{str(report.get('format', '')).upper()}` ({report.get('file_size', 0)} bytes)",
        f"- **SHA-256:** `{report.get('sha256', '')}`",
        f"- **Summary:** Trailing `{report.get('trailing_bytes', 0)} B` | Carved `{report.get('carved_count', 0)}` | LSB Hits `{report.get('lsb_hits', 0)}`",
        "",
    ]

    if flags:
        lines.extend(["## Flag Matches", ""])
        for fm in flags:
            lines.append(f"- **`{fm.get('match', '')}`** (`{fm.get('technique', '')}` @ `{fm.get('location', '')}`)")
        lines.append("")

    lines.extend(["## Findings", ""])
    if not findings:
        lines.append("_No steganography artifacts or embedded files detected._")
    else:
        lines.extend([
            "| Technique | Location | Size | Preview | Extracted Path |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ])
        for item in findings:
            lines.append(
                f"| `{item.get('technique', '')}` | `{item.get('location', '')}` | "
                f"{item.get('size_bytes', 0)} B | {_escape_md_cell(str(item.get('preview', '')))} | "
                f"`{item.get('extracted_path') or '-'}` |"
            )

    lines.append("")
    return "\n".join(lines)


def export_stego_markdown(report: dict[str, Any], out_path: str | Path) -> Path:
    """Write Markdown stego report to disk."""
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_stego_markdown(report), encoding="utf-8")
    return path


def _extract_domain_row(report: dict[str, Any]) -> dict[str, str]:
    by_src = {f.get("source"): f.get("metadata") or {} for f in (report.get("findings") or []) if f.get("status") == "found"}
    dns = by_src.get("dns_records", {})
    tls = by_src.get("tls_certificate", {})
    web = by_src.get("http_security", {})
    subs = by_src.get("crtsh_subdomains", {})
    issues = [p for p in (report.get("pivots") or []) if p.get("type") == "security_issue"]

    ips = _format_meta_val(dns.get("ips")) if dns.get("ips") else "-"
    tls_days = str(tls["days_remaining"]) + "d" if "days_remaining" in tls else "-"
    return {
        "domain": str(report.get("seed", "")),
        "ips": ips,
        "spf": str(dns.get("spf", "-")),
        "dmarc": str(dns.get("dmarc", "-")),
        "tls_days": tls_days,
        "headers": str(web.get("security_score", "-")),
        "subdomains": str(subs.get("subdomains_count", 0)),
        "issues": str(len(issues)),
    }


def render_domain_batch_terminal(reports: list[dict[str, Any]]) -> None:
    """Render a unified passive security posture scorecard for multiple domains."""
    rows = [_extract_domain_row(r) for r in reports]
    if not HAS_RICH:
        print(f"[osint-scout] Batch Domain Audit ({len(rows)} domains)")
        for r in rows:
            print(f"  - {r['domain']} | IP={r['ips']} | SPF={r['spf']} | DMARC={r['dmarc']} | Headers={r['headers']} | Issues={r['issues']}")
        return

    console = Console()
    console.print(
        Panel(
            f"[bold cyan]Domains Audited:[/bold cyan] {len(rows)}   [dim]Passive DNS / TLS / OWASP Headers[/dim]",
            title="[bold]ctfkit :: Batch Domain Security Scorecard[/bold]",
            expand=False,
        )
    )
    table = Table(show_lines=True)
    table.add_column("Domain", style="bold cyan", no_wrap=True)
    table.add_column("IPs", style="blue")
    table.add_column("SPF")
    table.add_column("DMARC")
    table.add_column("TLS Left", justify="right")
    table.add_column("Headers", justify="center")
    table.add_column("Subdomains", justify="right")
    table.add_column("Issues", justify="right", style="yellow")

    for r in rows:
        table.add_row(
            r["domain"], r["ips"], r["spf"], r["dmarc"],
            r["tls_days"], r["headers"], r["subdomains"], r["issues"],
        )
    console.print(table)


def render_domain_batch_markdown(reports: list[dict[str, Any]]) -> str:
    """Build a unified Markdown scorecard for batch passive domain audits."""
    rows = [_extract_domain_row(r) for r in reports]
    lines = [
        "# Batch Passive Domain Security Scorecard",
        "",
        f"- **Total Domains Audited:** {len(rows)}",
        "",
        "| Domain | IPs | SPF | DMARC | TLS Left | Security Headers | Subdomains | Security Issues |",
        "| :--- | :--- | :--- | :--- | ---: | :---: | ---: | ---: |",
    ]
    for r in rows:
        lines.append(
            f"| `{_escape_md_cell(r['domain'])}` | {_escape_md_cell(r['ips'])} | "
            f"{_escape_md_cell(r['spf'])} | {_escape_md_cell(r['dmarc'])} | "
            f"{r['tls_days']} | {r['headers']} | {r['subdomains']} | {r['issues']} |"
        )
    lines.append("")
    return "\n".join(lines)


def export_domain_batch_markdown(reports: list[dict[str, Any]], out_path: str | Path) -> Path:
    """Write batch domain Markdown scorecard to disk."""
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_domain_batch_markdown(reports), encoding="utf-8")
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
