"""Unit tests for the interactive ctfkit pixel-banner menu."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from cli.core.menu import BANNER, MENU_ITEMS, get_engine_statuses, run_interactive_menu


class InteractiveMenuTests(unittest.TestCase):
    def test_banner_and_menu_items_defined(self) -> None:
        self.assertIn("██", BANNER)
        self.assertGreaterEqual(len(MENU_ITEMS), 6)

    def test_engine_statuses_has_all_engines(self) -> None:
        st = get_engine_statuses()
        self.assertIn("osint-scout", st)
        self.assertIn("hash-audit", st)
        self.assertIn("file-fix", st)

    def test_menu_exits_cleanly_on_zero(self) -> None:
        called = []
        with patch("cli.core.menu._ask", return_value="0"), patch("cli.core.menu.render_banner_and_menu"):
            rc = run_interactive_menu(lambda argv: called.append(argv) or 0)
        self.assertEqual(rc, 0)
        self.assertEqual(called, [])


if __name__ == "__main__":
    unittest.main()
