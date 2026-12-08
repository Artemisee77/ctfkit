"""Unit tests for stego-kit Markdown formatter and CLI quick help."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cli.core.reporter import export_stego_markdown, render_stego_markdown
from cli.main import main

SAMPLE_STEGO_REPORT = {
    "tool": "stego-kit",
    "version": "0.1.0",
    "input_path": "/tmp/chall.png",
    "format": "png",
    "file_size": 2048,
    "sha256": "deadbeef",
    "trailing_bytes": 120,
    "carved_count": 1,
    "lsb_hits": 1,
    "flag_matches": [
        {
            "match": "CTF{lsb_pixel_secret}",
            "technique": "lsb_extract",
            "location": "RGB (LSB)",
        }
    ],
    "findings": [
        {
            "technique": "file_carving",
            "location": "offset 1928",
            "format": "ZIP",
            "size_bytes": 120,
            "preview": "Embedded ZIP (120 bytes)",
            "extracted_path": "/tmp/chall_carved/carved_01_offset_1928.zip",
        },
        {
            "technique": "lsb_extract",
            "location": "RGB (LSB)",
            "size_bytes": 21,
            "preview": "CTF{lsb_pixel_secret}",
        },
    ],
}


class StegoKitReporterTests(unittest.TestCase):
    def test_markdown_contains_flags_and_findings(self) -> None:
        md = render_stego_markdown(SAMPLE_STEGO_REPORT)
        self.assertIn("# Steganography & File Carving Report — `chall.png`", md)
        self.assertIn("CTF{lsb_pixel_secret}", md)
        self.assertIn("carved_01_offset_1928.zip", md)

    def test_export_markdown_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = export_stego_markdown(SAMPLE_STEGO_REPORT, Path(tmp) / "stego.md")
            self.assertTrue(out.is_file())
            self.assertIn("file_carving", out.read_text(encoding="utf-8"))

    def test_cli_stego_quick_help_returns_zero(self) -> None:
        self.assertEqual(main(["stego"]), 0)


if __name__ == "__main__":
    unittest.main()
