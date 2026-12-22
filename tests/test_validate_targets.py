from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.validate_targets import load_targets, main, normalize_hostname, parse_target


class NormalizeHostnameTests(unittest.TestCase):
    def test_normalizes_case_and_trailing_dot(self) -> None:
        self.assertEqual(normalize_hostname("API.Example.COM."), "api.example.com")

    def test_accepts_subdomains(self) -> None:
        self.assertEqual(normalize_hostname("a.b.example.co.uk"), "a.b.example.co.uk")

    def test_rejects_url_as_bare_hostname(self) -> None:
        with self.assertRaises(ValueError):
            normalize_hostname("https://example.com")

    def test_rejects_port_and_path_as_bare_hostname(self) -> None:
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


class ParseTargetTests(unittest.TestCase):
    def test_accepts_httpx_url_and_reduces_it_to_origin(self) -> None:
        target, hostname = parse_target("HTTPS://API.Example.COM:8443/login?next=/admin")
        self.assertEqual(target, "https://api.example.com:8443")
        self.assertEqual(hostname, "api.example.com")

    def test_accepts_bare_hostname(self) -> None:
        self.assertEqual(parse_target("API.example.com"), ("api.example.com", "api.example.com"))

    def test_rejects_non_http_scheme(self) -> None:
        with self.assertRaises(ValueError):
            parse_target("ftp://example.com/file")

    def test_rejects_url_credentials(self) -> None:
        with self.assertRaises(ValueError):
            parse_target("https://user:secret@example.com")


class TargetListTests(unittest.TestCase):
    def test_keeps_all_valid_domains_without_scope_file(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "targets.txt"
            source.write_text(
                "https://api.example.com/health\n"
                "https://api.example.com/status\n"
                "dev.other-program.net\n",
                encoding="utf-8",
            )
            result = load_targets(source)
        self.assertEqual(result.targets, ["https://api.example.com", "dev.other-program.net"])
        self.assertEqual(result.invalid_count, 0)

    def test_deduplicates_normalized_targets(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "targets.txt"
            source.write_text("API.example.com\napi.example.com.\n", encoding="utf-8")
            result = load_targets(source)
        self.assertEqual(result.targets, ["api.example.com"])

    def test_tracks_malformed_lines_without_dropping_valid_targets(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "targets.txt"
            source.write_text(
                "good.example.com\nftp://bad.example.com/file\nanother.example.net\n",
                encoding="utf-8",
            )
            result = load_targets(source)
        self.assertEqual(result.targets, ["good.example.com", "another.example.net"])
        self.assertEqual(result.invalid_count, 1)

    def test_cli_writes_valid_targets_and_succeeds_when_some_lines_are_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "targets.txt"
            output = Path(temp_dir) / "validated.txt"
            source.write_text(
                "good.example.com\nftp://bad.example.com/file\nanother.example.net\n",
                encoding="utf-8",
            )
            with patch("sys.argv", ["validate_targets.py", "--input", str(source), "--output", str(output)]):
                exit_code = main()
            self.assertEqual(exit_code, 0)
            self.assertEqual(output.read_text(encoding="utf-8").splitlines(),
                             ["good.example.com", "another.example.net"])

    def test_target_limit_is_optional(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "targets.txt"
            source.write_text("a.example.com\nb.example.com\nc.example.com\n", encoding="utf-8")
            unlimited = load_targets(source)
            limited = load_targets(source, max_targets=2)
        self.assertEqual(len(unlimited.targets), 3)
        self.assertTrue(limited.exceeded_limit)


if __name__ == "__main__":
    unittest.main()
