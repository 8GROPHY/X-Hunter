from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scripts.validate_targets import load_targets, normalize_hostname


class NormalizeHostnameTests(unittest.TestCase):
    def test_normalizes_case_and_trailing_dot(self) -> None:
        self.assertEqual(normalize_hostname("API.Example.COM."), "api.example.com")

    def test_accepts_subdomains(self) -> None:
        self.assertEqual(normalize_hostname("a.b.example.co.uk"), "a.b.example.co.uk")

    def test_rejects_url(self) -> None:
        with self.assertRaises(ValueError):
            normalize_hostname("https://example.com")

    def test_rejects_port_and_path(self) -> None:
        for value in ("example.com:8443", "example.com/login"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                normalize_hostname(value)

    def test_rejects_wildcard(self) -> None:
        with self.assertRaises(ValueError):
            normalize_hostname("*.example.com")

    def test_rejects_ip_address(self) -> None:
        with self.assertRaises(ValueError):
            normalize_hostname("192.0.2.10")

    def test_rejects_single_label(self) -> None:
        with self.assertRaises(ValueError):
            normalize_hostname("localhost")


class LoadTargetsTests(unittest.TestCase):
    def test_ignores_comments_and_deduplicates(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "targets.txt"
            source.write_text("# comment\nAPI.example.com\napi.example.com\n\nwww.example.org\n", encoding="utf-8")
            targets, errors = load_targets(source)
        self.assertEqual(targets, ["api.example.com", "www.example.org"])
        self.assertEqual(errors, [])

    def test_reports_invalid_lines(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "targets.txt"
            source.write_text("good.example.com\nhttps://bad.example.com\n", encoding="utf-8")
            targets, errors = load_targets(source)
        self.assertEqual(targets, ["good.example.com"])
        self.assertEqual(len(errors), 1)
        self.assertIn("line 2", errors[0])


if __name__ == "__main__":
    unittest.main()
