"""Unit tests for ctfkit CLI reporter (JSON, Markdown, Mermaid)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from cli.core.reporter import (
    build_mermaid_graph,
    export_json,
    export_markdown,
    render_domain_batch_markdown,
    render_markdown_report,
)


SAMPLE_REPORT = {
    "tool": "osint-scout",
    "version": "0.1.0",
    "mode": "username",
    "seed": "alice",
    "started_at": "2026-12-06T00:00:00Z",
    "duration_ms": 412,
    "findings": [
        {
            "source": "github",
            "category": "developer",
            "url_or_path": "https://github.com/alice",
            "status": "found",
            "confidence": "high",
            "metadata": {
                "display_name": 'Alice "Sec"',
                "bio": "CTF player | blog: https://alice.example.org",
            },
        },
        {
            "source": "reddit",
            "category": "forum",
            "url_or_path": "https://www.reddit.com/user/alice",
            "status": "not_found",
            "confidence": "",
        },
    ],
    "pivots": [
        {
            "type": "domain",
            "value": "alice.example.org",
            "from_source": "github",
            "extra": {},
        }
    ],
    "edges": [
        {"from": "seed:alice", "to": "github", "relation": "found_on"},
        {"from": "github", "to": "domain:alice.example.org", "relation": "links_to"},
    ],
    "manual_links": [
        {
            "name": "instagram",
            "category": "social",
            "url": "https://www.instagram.com/alice/",
        }
    ],
}


class ReporterTests(unittest.TestCase):
    def test_mermaid_graph_contains_quoted_nodes_and_edges(self) -> None:
        graph = build_mermaid_graph(SAMPLE_REPORT)
        self.assertIn("flowchart LR", graph)
        self.assertIn('n0["seed:alice"]', graph)
        self.assertIn("n0 -->|found_on| n1", graph)
        self.assertIn("n1 -->|links_to| n2", graph)

    def test_markdown_report_contains_sections_and_escaping(self) -> None:
        md = render_markdown_report(SAMPLE_REPORT)
        self.assertIn("# OSINT Report — `alice`", md)
        self.assertIn("```mermaid", md)
        self.assertIn("## Auto-Pivot Entities", md)
        self.assertIn("## Manual Pivot Links", md)
        self.assertIn("instagram", md)
        # Pipe in bio should be escaped in markdown table
        self.assertIn("\\|", md)

    def test_export_json_and_markdown_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = export_json(SAMPLE_REPORT, Path(tmp) / "out.json")
            md_path = export_markdown(SAMPLE_REPORT, Path(tmp) / "out.md")

            loaded = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(loaded["seed"], "alice")
            self.assertIn("flowchart LR", md_path.read_text(encoding="utf-8"))


    def test_domain_batch_markdown_scorecard(self) -> None:
        reports = [
            {
                "seed": "example.com",
                "findings": [
                    {
                        "source": "dns_records",
                        "status": "found",
                        "metadata": {"ips": ["93.184.216.34"], "spf": "strict (-all)", "dmarc": "strict (p=reject)"},
                    },
                    {
                        "source": "tls_certificate",
                        "status": "found",
                        "metadata": {"days_remaining": 85},
                    },
                    {
                        "source": "http_security",
                        "status": "found",
                        "metadata": {"security_score": "4/5"},
                    },
                ],
                "pivots": [{"type": "security_issue", "value": "Missing CSP"}],
            }
        ]
        md = render_domain_batch_markdown(reports)
        self.assertIn("# Batch Passive Domain Security Scorecard", md)
        self.assertIn("`example.com`", md)
        self.assertIn("93.184.216.34", md)
        self.assertIn("4/5", md)


if __name__ == "__main__":
    unittest.main()
