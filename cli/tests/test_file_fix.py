"""Unit tests for file-fix Markdown formatter and CLI quick help."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cli.core.reporter import export_file_fix_markdown, render_file_fix_markdown
from cli.main import main

SAMPLE_FIX_REPORT = {
    "tool": "file-fix",
    "version": "0.1.0",
    "mode": "repair",
    "input_path": "/tmp/chall.png",
    "output_path": "/tmp/chall_fixed.png",
    "detected_format": "png",
    "status": "repaired",
    "original_size": 1024,
    "repaired_size": 1036,
    "original_sha256": "aaaa",
    "repaired_sha256": "bbbb",
    "issues": ["Corrupted 8-byte PNG signature", "Invalid PNG IHDR dimensions (0x0)"],
    "actions": [
        "Restored standard 8-byte PNG signature",
        "Recovered true PNG dimensions 640x480 via IHDR CRC32 match",
    ],
    "notes": ["Detected 24 trailing bytes appended after IEND"],
}


class FileFixReporterTests(unittest.TestCase):
    def test_markdown_contains_issues_actions_and_hashes(self) -> None:
        md = render_file_fix_markdown(SAMPLE_FIX_REPORT)
        self.assertIn("# File Forensics & Repair Report — `chall.png`", md)
        self.assertIn("**REPAIRED**", md)
        self.assertIn("Recovered true PNG dimensions 640x480", md)
        self.assertIn("Detected 24 trailing bytes", md)

    def test_export_markdown_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = export_file_fix_markdown(SAMPLE_FIX_REPORT, Path(tmp) / "fix.md")
            self.assertTrue(out.is_file())
            self.assertIn("chall_fixed.png", out.read_text(encoding="utf-8"))

    def test_cli_fix_quick_help_returns_zero(self) -> None:
        self.assertEqual(main(["fix"]), 0)


if __name__ == "__main__":
    unittest.main()
