from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scripts.validate_targets import (
    is_in_scope,
    load_scope,
    load_targets,
    normalize_hostname,
    parse_target,
)


class NormalizeHostnameTests(unittest.TestCase):
    def test_normalizes_case_and_trailing_dot(self) -> None:
        self.assertEqual(normalize_hostname("API.Example.COM."), "api.example.com")

    def test_accepts_subdomains(self) -> None:
        self.assertEqual(normalize_hostname("a.b.example.co.uk"), "a.b.example.co.uk")

    def test_rejects_url_as_scope_hostname(self) -> None:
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


class ScopeTests(unittest.TestCase):
    def test_scope_matches_root_and_subdomains_only(self) -> None:
        scope = {"example.com"}
        self.assertTrue(is_in_scope("example.com", scope))
        self.assertTrue(is_in_scope("api.dev.example.com", scope))
        self.assertFalse(is_in_scope("notexample.com", scope))
        self.assertFalse(is_in_scope("example.org", scope))

    def test_load_scope_requires_at_least_one_root(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            scope_file = Path(temp_dir) / "scope.txt"
            scope_file.write_text("# add authorized roots here\\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                load_scope(scope_file)

    def test_load_scope_normalizes_domains(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            scope_file = Path(temp_dir) / "scope.txt"
            scope_file.write_text("Example.COM.\\nexample.com\\n", encoding="utf-8")
            self.assertEqual(load_scope(scope_file), {"example.com"})

    def test_load_scope_rejects_url_entries(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            scope_file = Path(temp_dir) / "scope.txt"
            scope_file.write_text("https://example.com\\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                load_scope(scope_file)

    def test_filters_out_of_scope_and_deduplicates(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "targets.txt"
            source.write_text(
                "https://api.example.com/health\\n"
                "https://api.example.com/status\\n"
                "https://other.com\\n"
                "dev.example.com\\n",
                encoding="utf-8",
            )
            result = load_targets(source, {"example.com"})
        self.assertEqual(result.targets, ["https://api.example.com", "dev.example.com"])
        self.assertEqual(result.out_of_scope_count, 1)
        self.assertEqual(result.invalid_count, 0)

    def test_rejects_malformed_lines(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "targets.txt"
            source.write_text("good.example.com\\nftp://bad.example.com\\n", encoding="utf-8")
            result = load_targets(source, {"example.com"})
        self.assertEqual(result.targets, ["good.example.com"])
        self.assertEqual(result.invalid_count, 1)

    def test_enforces_target_limit(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "targets.txt"
            source.write_text(
                "a.example.com\\nb.example.com\\nc.example.com\\n",
                encoding="utf-8",
            )
            result = load_targets(source, {"example.com"}, max_targets=2)
        self.assertTrue(result.exceeded_limit)


if __name__ == "__main__":
    unittest.main()
