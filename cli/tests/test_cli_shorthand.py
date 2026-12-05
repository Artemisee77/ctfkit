"""Unit tests for shorthand CLI argument normalization."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cli.main import normalize_argv


class ShorthandTests(unittest.TestCase):
    def test_osint_username_shorthand(self) -> None:
        self.assertEqual(
            normalize_argv(["osint", "Artemisee77", "--out-md", "out.md"]),
            ["osint", "username", "Artemisee77", "--out-md", "out.md"],
        )

    def test_osint_existing_file_routes_to_meta(self) -> None:
        with tempfile.NamedTemporaryFile() as tmp:
            self.assertEqual(
                normalize_argv(["osint", tmp.name]),
                ["osint", "meta", tmp.name],
            )

    def test_osint_domain_shorthand(self) -> None:
        self.assertEqual(
            normalize_argv(["osint", "tandur.danipinion.my.id", "--out-md", "out.md"]),
            ["osint", "domain", "tandur.danipinion.my.id", "--out-md", "out.md"],
        )
        self.assertEqual(
            normalize_argv(["osint", "https://example.com/login"]),
            ["osint", "domain", "https://example.com/login"],
        )

    def test_explicit_subcommands_unchanged(self) -> None:
        self.assertEqual(normalize_argv(["osint", "sites"]), ["osint", "sites"])
        self.assertEqual(
            normalize_argv(["osint", "username", "alice"]),
            ["osint", "username", "alice"],
        )
        self.assertEqual(
            normalize_argv(["osint", "domain", "example.com"]),
            ["osint", "domain", "example.com"],
        )
        self.assertEqual(
            normalize_argv(["osint", "meta", "missing.jpg"]),
            ["osint", "meta", "missing.jpg"],
        )

    def test_help_flag_unchanged(self) -> None:
        self.assertEqual(normalize_argv(["osint", "-h"]), ["osint", "-h"])
        self.assertTrue(Path("README.md").exists())


if __name__ == "__main__":
    unittest.main()
