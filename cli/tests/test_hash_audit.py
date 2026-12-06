"""Unit tests for hash-audit Markdown formatter and CLI quick help."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cli.core.reporter import export_hash_audit_markdown, render_hash_audit_markdown
from cli.main import main

SAMPLE_HASH_REPORT = {
    "tool": "hash-audit",
    "version": "0.1.0",
    "started_at": "2026-12-06T14:55:00Z",
    "total": 2,
    "summary": {"STRONG": 1, "ACCEPTABLE": 0, "WEAK": 0, "CRITICAL": 1, "UNKNOWN": 0},
    "items": [
        {
            "input_preview": "$argon2id$v=19$m=65536...",
            "length": 70,
            "encoding": "PHC ($argon2id$)",
            "primary_algorithm": "argon2id",
            "candidates": ["argon2id"],
            "salted": True,
            "rating": "STRONG",
            "findings": ["Meets OWASP Argon2id baseline"],
            "recommendation": "Configuration meets OWASP recommendations.",
        },
        {
            "input_preview": "5d41402abc4b2a76b9719d911...",
            "length": 32,
            "encoding": "hex",
            "primary_algorithm": "MD5",
            "candidates": ["MD5", "NTLM", "MD4"],
            "salted": False,
            "rating": "CRITICAL",
            "findings": ["128-bit raw unsalted digest"],
            "recommendation": "Use Argon2id or bcrypt.",
        },
    ],
}


class HashAuditReporterTests(unittest.TestCase):
    def test_markdown_contains_summary_and_ratings(self) -> None:
        md = render_hash_audit_markdown(SAMPLE_HASH_REPORT)
        self.assertIn("# Hash Identification & OWASP Storage Audit Report", md)
        self.assertIn("STRONG: `1`", md)
        self.assertIn("CRITICAL: `1`", md)
        self.assertIn("**argon2id**", md)
        self.assertIn("MD5, NTLM, MD4", md)

    def test_export_markdown_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = export_hash_audit_markdown(SAMPLE_HASH_REPORT, Path(tmp) / "audit.md")
            self.assertTrue(out.is_file())
            self.assertIn("OWASP", out.read_text(encoding="utf-8"))

    def test_cli_hash_quick_help_returns_zero(self) -> None:
        self.assertEqual(main(["hash"]), 0)


if __name__ == "__main__":
    unittest.main()
