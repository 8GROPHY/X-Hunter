# Nuclei New Templates — Daily Subdomain Scan

A small, extensible GitHub Actions project that runs **only the new Nuclei templates added in the latest nuclei-templates release** against an explicit list of subdomains.

## What it does

1. Reads HTTP(S) URLs or bare hostnames from `targets/subdomains.txt` (including httpx output).
2. Extracts each URL origin and validates the hostname.
3. Keeps only exact root domains and subdomains covered by `targets/in_scope_domains.txt`; all other hosts are excluded.
4. Enforces a default maximum of 5,000 unique in-scope targets per run.
3. Installs the latest Nuclei CLI and updates the community templates.
4. Runs Nuclei with `-nt` and conservative default rate/concurrency limits.
5. Saves one dated, compressed JSONL result file and a JSON summary under `results/`.
6. Commits the results back to the same repository.

## Schedule

The workflow runs every day at **06:00 UTC** (`0 6 * * *`). It can also be started manually from **Actions → Daily Nuclei New Templates → Run workflow**.

Scheduled workflows run from the default branch. Ensure the workflow and target list are committed to `main`. GitHub may delay scheduled workflow starts during periods of high load.

## Add targets

Edit `targets/in_scope_domains.txt` first and add only root domains that are explicitly authorized for testing:

```text
# Root domains only; no schemes, paths, ports, or wildcards.
example.com
example.org
```

Then add URLs from httpx or bare hostnames to `targets/subdomains.txt`:

```text
https://app.example.com/
https://api.example.com/status
staging.example.org
```

The validator strips URL paths and queries, preserves HTTP/HTTPS scheme and explicit port, deduplicates origins, and passes only hosts equal to an allowed root or ending at a DNS label boundary beneath that root. For example, `api.example.com` matches `example.com`, but `notexample.com` does not. Out-of-scope entries are excluded and reported. Malformed entries fail validation.

The default cap is 5,000 unique in-scope targets per run. Larger programs should be split into authorized batches rather than launching an unbounded scan.

**Authorization:** only list domains that you own or are explicitly authorized to assess under the applicable bug-bounty program rules. The scope file is a technical guardrail, not proof of authorization. This project does not perform subdomain discovery.

## Results

Each run creates:

```text
results/YYYY-MM-DD/
├── findings.jsonl.gz
└── summary.json
```

`findings.jsonl.gz` contains Nuclei JSONL findings, compressed to reduce repository growth. `summary.json` records the UTC run time, target count, finding count, Nuclei version, and scan exit code. Download and inspect the JSONL file with:

```bash
gzip -dc results/YYYY-MM-DD/findings.jsonl.gz
```

Results are committed to the same branch that triggered the workflow. The repository therefore needs to allow GitHub Actions to write repository contents:

**Settings → Actions → General → Workflow permissions → Read and write permissions**.

The workflow also declares `permissions: contents: write`. No personal access token or other secret is required.

## Configuration

Defaults are intentionally conservative and can be tuned in `.github/workflows/daily-nuclei.yml`:

| Variable | Default | Purpose |
|---|---:|---|
| `NUCLEI_RATE_LIMIT` | `10` | Maximum requests per second |
| `NUCLEI_CONCURRENCY` | `10` | Templates executed in parallel |
| `NUCLEI_BULK_SIZE` | `10` | Hosts processed per template in parallel |
| `NUCLEI_TIMEOUT` | `8` | Per-request timeout in seconds |
| `NUCLEI_RETRIES` | `1` | Retries for failed requests |

The workflow updates Nuclei templates before scanning. Nuclei's `-nt` option runs only templates added in the latest nuclei-templates release; it does **not** mean templates added since the previous daily run. If no new templates are present in the latest release, a run may produce no findings.

## Extending the project

Target validation, result metadata generation, tests, and workflow orchestration are separate so future stages can be added without rewriting the scan workflow. Possible additions include notifications, deduplication across days, severity dashboards, multiple target groups, custom templates, and moving long-term result storage to object storage or releases if Git history becomes too large.

## Local validation

Requires Python 3.10+:

```bash
python3 -m unittest discover -s tests -v
python3 scripts/validate_targets.py --input targets/subdomains.txt --scope targets/in_scope_domains.txt --max-targets 5000 --output /tmp/validated-targets.txt
```

The scheduled workflow fails fast when no authorized scope roots or no matching targets are configured. Add authorized root domains to `targets/in_scope_domains.txt` before starting a scan.
