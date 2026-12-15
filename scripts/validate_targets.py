#!/usr/bin/env python3
"""Normalize httpx URLs/hostnames and restrict targets to an explicit scope."""

from __future__ import annotations

import argparse
import ipaddress
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)
_SAMPLE_LIMIT = 10


def normalize_hostname(value: str) -> str:
    """Return a normalized ASCII DNS hostname or raise ValueError."""
    raw = value.strip()
    if not raw:
        raise ValueError("empty hostname")
    if any(char in raw for char in "/:@?#[]\\"):
        raise ValueError("expected a hostname only")
    if any(char.isspace() for char in raw):
        raise ValueError("whitespace is not allowed inside a hostname")
    if raw.startswith("*.") or "*" in raw:
        raise ValueError("wildcard hostnames are not allowed")

    hostname = raw.rstrip(".").lower()
    if not hostname or len(hostname) > 253:
        raise ValueError("hostname length is invalid")

    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        raise ValueError("IP addresses are not accepted; provide DNS hostnames")

    try:
        ascii_hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("hostname is not valid IDNA") from exc

    labels = ascii_hostname.split(".")
    if len(labels) < 2:
        raise ValueError("fully qualified DNS hostname required")
    if any(not label or len(label) > 63 or not _LABEL_RE.fullmatch(label) for label in labels):
        raise ValueError("hostname contains an invalid DNS label")
    if len(labels[-1]) < 2:
        raise ValueError("top-level domain must contain at least two characters")
    return ascii_hostname


def parse_target(value: str) -> tuple[str, str]:
    """Return (Nuclei target, hostname); URLs are reduced to their origin."""
    raw = value.strip()
    if not raw:
        raise ValueError("empty target")

    if "://" not in raw:
        hostname = normalize_hostname(raw)
        return hostname, hostname

    try:
        parsed = urlsplit(raw)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            raise ValueError("only http:// and https:// URLs are accepted")
        if not parsed.netloc or not parsed.hostname:
            raise ValueError("URL must contain a valid hostname")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("URL credentials are not allowed")
        hostname = normalize_hostname(parsed.hostname)
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"invalid HTTP(S) URL: {exc}") from exc

    authority = hostname if port is None else f"{hostname}:{port}"
    return f"{scheme}://{authority}", hostname


def load_scope(scope_path: Path) -> set[str]:
    """Load exact root domains from an explicit scope file."""
    domains: set[str] = set()
    try:
        lines = scope_path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise RuntimeError(f"cannot read scope file {scope_path}: {exc}") from exc

    for line_number, line in enumerate(lines, start=1):
        candidate = line.strip()
        if not candidate or candidate.startswith("#"):
            continue
        try:
            domains.add(normalize_hostname(candidate))
        except ValueError as exc:
            raise RuntimeError(f"invalid scope entry on line {line_number}: {exc}") from exc

    if not domains:
        raise RuntimeError(
            f"{scope_path} has no scope domains. Add only root domains explicitly authorized for testing."
        )
    return domains


def is_in_scope(hostname: str, scope_domains: set[str]) -> bool:
    """Match an exact root domain or a true DNS subdomain boundary."""
    return any(hostname == domain or hostname.endswith("." + domain) for domain in scope_domains)


@dataclass
class TargetLoadResult:
    targets: list[str] = field(default_factory=list)
    invalid_count: int = 0
    invalid_samples: list[str] = field(default_factory=list)
    out_of_scope_count: int = 0
    out_of_scope_samples: list[str] = field(default_factory=list)
    exceeded_limit: bool = False


def load_targets(
    input_path: Path,
    scope_domains: set[str],
    max_targets: int = 5000,
) -> TargetLoadResult:
    """Normalize input, discard out-of-scope hosts and enforce a target cap."""
    if not scope_domains:
        raise RuntimeError("scope domain list is empty")
    if max_targets < 1:
        raise RuntimeError("max_targets must be greater than zero")

    result = TargetLoadResult()
    seen: set[str] = set()

    try:
        lines = input_path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise RuntimeError(f"cannot read input file {input_path}: {exc}") from exc

    for line_number, line in enumerate(lines, start=1):
        candidate = line.strip()
        if not candidate or candidate.startswith("#"):
            continue

        try:
            target, hostname = parse_target(candidate)
        except ValueError as exc:
            result.invalid_count += 1
            if len(result.invalid_samples) < _SAMPLE_LIMIT:
                result.invalid_samples.append(f"line {line_number}: {exc}: {candidate[:180]!r}")
            continue

        if not is_in_scope(hostname, scope_domains):
            result.out_of_scope_count += 1
            if len(result.out_of_scope_samples) < _SAMPLE_LIMIT:
                result.out_of_scope_samples.append(hostname)
            continue

        if target in seen:
            continue
        if len(seen) >= max_targets:
            result.exceeded_limit = True
            break

        seen.add(target)
        result.targets.append(target)

    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path, help="Input httpx URL/hostname list")
    parser.add_argument("--scope", required=True, type=Path, help="Explicit root-domain allowlist")
    parser.add_argument("--output", required=True, type=Path, help="Write validated in-scope targets here")
    parser.add_argument("--max-targets", type=int, default=5000, help="Maximum unique targets per run")
    args = parser.parse_args()

    try:
        scope_domains = load_scope(args.scope)
        result = load_targets(args.input, scope_domains, args.max_targets)
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(f"Loaded {len(scope_domains)} authorized scope root(s).")
    print(f"Matched {len(result.targets)} unique in-scope target(s).")
    if result.out_of_scope_count:
        print(
            f"Excluded {result.out_of_scope_count} out-of-scope input line(s); "
            f"examples: {', '.join(result.out_of_scope_samples)}",
            file=sys.stderr,
        )
    if result.invalid_count:
        for error in result.invalid_samples:
            print(f"ERROR: {error}", file=sys.stderr)
        print(
            f"Rejected input: {result.invalid_count} malformed line(s). "
            f"Showing at most {_SAMPLE_LIMIT} examples.",
            file=sys.stderr,
        )
        return 2
    if result.exceeded_limit:
        print(
            f"ERROR: more than {args.max_targets} unique in-scope targets. "
            "Split the list into smaller authorized batches or deliberately adjust --max-targets.",
            file=sys.stderr,
        )
        return 2
    if not result.targets:
        print("ERROR: no targets matched the explicit scope allowlist.", file=sys.stderr)
        return 2

    try:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text("\\n".join(result.targets) + "\\n", encoding="utf-8")
    except OSError as exc:
        print(f"ERROR: cannot write validated targets: {exc}", file=sys.stderr)
        return 2

    print(f"Wrote {len(result.targets)} in-scope target(s) to {args.output}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
