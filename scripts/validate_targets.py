#!/usr/bin/env python3
"""Validate a plain-text list of DNS hostnames before scanning."""

from __future__ import annotations

import argparse
import ipaddress
import re
import sys
from pathlib import Path

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)


def normalize_hostname(value: str) -> str:
    """Return a normalized ASCII hostname or raise ValueError."""
    raw = value.strip()
    if not raw:
        raise ValueError("empty hostname")
    if any(char in raw for char in "/:@?#[]\\"):
        raise ValueError("expected a hostname only (no scheme, port, path, or URL syntax)")
    if any(char.isspace() for char in raw):
        raise ValueError("whitespace is not allowed inside a hostname")
    if raw.startswith("*.") or "*" in raw:
        raise ValueError("wildcard targets are not allowed; list explicit subdomains")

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
        raise ValueError("fully qualified DNS hostname required (for example: app.example.com)")
    if any(not label or len(label) > 63 or not _LABEL_RE.fullmatch(label) for label in labels):
        raise ValueError("hostname contains an invalid DNS label")
    if len(labels[-1]) < 2:
        raise ValueError("top-level domain must contain at least two characters")
    return ascii_hostname


def load_targets(input_path: Path) -> tuple[list[str], list[str]]:
    targets: list[str] = []
    errors: list[str] = []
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
            hostname = normalize_hostname(candidate)
        except ValueError as exc:
            errors.append(f"line {line_number}: {exc}: {candidate!r}")
            continue
        if hostname not in seen:
            seen.add(hostname)
            targets.append(hostname)

    return targets, errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path, help="Input subdomains file")
    parser.add_argument("--output", required=True, type=Path, help="Write validated targets here")
    parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="Treat an empty/comment-only target file as a valid no-scan state",
    )
    args = parser.parse_args()

    try:
        targets, errors = load_targets(args.input)
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        print(f"Rejected input: {len(errors)} invalid line(s). Fix the file before scanning.", file=sys.stderr)
        return 2

    if not targets and not args.allow_empty:
        print("ERROR: no valid targets found in the input file", file=sys.stderr)
        return 2

    try:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text("\n".join(targets) + ("\n" if targets else ""), encoding="utf-8")
    except OSError as exc:
        print(f"ERROR: cannot write validated targets: {exc}", file=sys.stderr)
        return 2

    if not targets:
        print("No targets configured; scan will be skipped.")
    else:
        print(f"Validated {len(targets)} unique hostname(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
