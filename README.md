# Attack Surface & OSINT Recon Toolkit

A passive-first toolkit for authorized external attack-surface discovery, inventory normalization, risk triage and reporting.

## Safety first

Only run active checks against assets you own or have explicit written authorization to test. The default pipeline is passive-only; active checks require `--include-active`. Heuristic risk scores are prioritization aids, not CVSS scores or confirmed vulnerabilities. Candidate findings require human validation. See `docs/00-legal-and-ethics.md` and `docs/04-safe-execution.md`.

## Quick start

```bash
make setup
cp .env.example .env
make run DOMAIN=example.com
```

## Platform capabilities

- Central TOML configuration in `config/toolkit.toml`; secrets are read from environment variables.
- Structured JSON Lines logs and SQLite scan execution history.
- Canonical asset deduplication with source provenance.
- Explainable heuristic risk scoring and confidence labels; candidate signals are never called confirmed vulnerabilities.
- Interactive offline HTML dashboard with text, type and risk filters.
- Executive Markdown and technical JSON/CSV exports, plus PDF output when supported.
- Docker deployment via `docker compose`.
- DefectDojo Generic Findings Import export; network upload is explicitly opt-in.

Read `docs/05-platform-operations.md` for setup and integration details.

## Commands

```bash
make run DOMAIN=example.com
make run-active DOMAIN=example.com # written authorization required
make history
make test
python3 scripts/platform_core.py history --limit 25 --target example.com
python3 scripts/platform_core.py export-defectdojo reports/reports/inventory.json
python3 scripts/integrations.py reports/defectdojo-findings.json # dry-run
```

Override config with `AST_CONFIG=/path/to/config.toml` or `--config`. TOML stores environment-variable names, never credential values. Keep `.env` and `reports/` private.

## Outputs

`reports/data/` raw JSON; `reports/reports/` deduplicated inventory, interactive dashboard, executive summary, technical JSON/CSV and PDF; `reports/scan-history.sqlite3` scan history; `reports/toolkit.jsonl` structured logs.

Python 3.11+ is required. Run `make test` for local checks.
