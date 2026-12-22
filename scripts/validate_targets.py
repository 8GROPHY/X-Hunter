#!/usr/bin/env python3
"""Normalize and validate every HTTP(S) URL or DNS hostname in the input list."""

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
    if "*" in raw:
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


@dataclass
class TargetLoadResult:
    targets: list[str] = field(default_factory=list)
    invalid_count: int = 0
    invalid_samples: list[str] = field(default_factory=list)
    exceeded_limit: bool = False


def load_targets(input_path: Path, max_targets: int | None = None) -> TargetLoadResult:
    """Validate and deduplicate every input target; no scope-file filtering."""
    if max_targets is not None and max_targets < 1:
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
            target, _hostname = parse_target(candidate)
        except ValueError as exc:
            result.invalid_count += 1
            if len(result.invalid_samples) < _SAMPLE_LIMIT:
                result.invalid_samples.append(f"line {line_number}: {exc}: {candidate[:180]!r}")
            continue
        if target in seen:
            continue
        if max_targets is not None and len(seen) >= max_targets:
            result.exceeded_limit = True
            break
        seen.add(target)
        result.targets.append(target)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path, help="Input httpx URL/hostname list")
    parser.add_argument("--output", required=True, type=Path, help="Write validated targets here")
    parser.add_argument(
        "--max-targets", type=int, default=None,
        help="Optional maximum unique targets (unlimited when omitted)",
    )
    args = parser.parse_args()

    try:
        result = load_targets(args.input, args.max_targets)
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if result.exceeded_limit:
        print(
            f"ERROR: more than {args.max_targets} unique targets. "
            "Remove the cap or deliberately increase --max-targets.",
            file=sys.stderr,
        )
        return 2
    if not result.targets:
        print("ERROR: input file contains no valid targets.", file=sys.stderr)
        return 2

    try:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text("\n".join(result.targets) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"ERROR: cannot write validated targets: {exc}", file=sys.stderr)
        return 2

    print(f"Validated {len(result.targets)} unique target(s) from the complete input list.")
    if result.invalid_count:
        for error in result.invalid_samples:
            print(f"WARNING: skipped {error}", file=sys.stderr)
        print(
            f"Skipped {result.invalid_count} malformed line(s); "
            f"showing at most {_SAMPLE_LIMIT} examples. Valid targets will still be scanned.",
            file=sys.stderr,
        )
    print(f"Wrote {len(result.targets)} target(s) to {args.output}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
