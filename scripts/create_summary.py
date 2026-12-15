#!/usr/bin/env python3
"""Create machine-readable metadata for one Nuclei scan run."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--targets", required=True, type=Path)
    parser.add_argument("--findings", required=True, type=Path)
    parser.add_argument("--nuclei-version", required=True)
    parser.add_argument("--scan-exit-code", required=True, type=int)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()

    target_count = sum(1 for line in args.targets.read_text(encoding="utf-8").splitlines() if line.strip())
    finding_count = 0
    if args.findings.exists():
        with args.findings.open("r", encoding="utf-8", errors="replace") as findings_file:
            finding_count = sum(1 for line in findings_file if line.strip())

    summary = {
        "scan_time_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scanner": "ProjectDiscovery Nuclei",
        "mode": "new-templates-latest-release",
        "nuclei_version": args.nuclei_version.strip(),
        "target_count": target_count,
        "finding_count": finding_count,
        "scan_exit_code": args.scan_exit_code,
        "findings_file": "findings.jsonl.gz",
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
