# Platform operations

## Configuration and secrets

Copy `.env.example` to `.env` and place API credentials in environment variables.
Never commit `.env` or credentials. `config/toolkit.toml` contains safe defaults
and environment-variable *names*, not secret values. Override the config path with
`AST_CONFIG=/path/to/config.toml`.

## Scan history and structured logs

Each pipeline run is recorded in SQLite (default: `reports/scan-history.sqlite3`).
JSON Lines logs are written to `reports/toolkit.jsonl` and stderr. Inspect history:

```bash
python3 scripts/platform_core.py history --limit 25
python3 scripts/platform_core.py history --target example.com
```

## Inventory quality and risk triage

The merged inventory is normalized and deduplicated by asset type and canonical
value. Each item receives a 0–100 heuristic prioritization score, confidence,
assessment label, and plain-language reasons. Scores are triage hints, not CVSS,
proof of exploitability, or confirmed vulnerabilities. Candidate findings require
human verification; low-confidence signals are explicitly marked.

## Dashboard and reports

The pipeline emits a self-contained interactive HTML dashboard, normalized JSON
and CSV inventory, and (when WeasyPrint is available) a PDF report. The dashboard
supports text filtering, type filtering and risk sorting. The JSON/CSV exports
are suitable for downstream analysis and technical review.

## Docker

```bash
docker compose build
docker compose run --rm scanner example.com --out /app/reports
```

The default container command runs passive collection only. Do not add
`--include-active` unless the target is in written scope.

## Vulnerability management

Create a DefectDojo-compatible Generic Findings Import payload without sending it:

```bash
python3 scripts/platform_core.py export-defectdojo reports/reports/inventory.json
python3 scripts/integrations.py reports/defectdojo-findings.json
```

To upload, configure an HTTPS DefectDojo URL, enable the integration in TOML,
set `DEFECTDOJO_API_KEY` and `DEFECTDOJO_ENGAGEMENT_ID`, then explicitly add
`--send`. Upload is never automatic. Validate heuristic findings before import.

## Data handling

Scan history, logs and generated reports can contain sensitive organizational
metadata. Restrict filesystem permissions, define retention periods, and avoid
committing the `reports/` directory.
