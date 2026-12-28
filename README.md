# Attack Surface & OSINT Recon Toolkit

Passive-first tooling for authorized external attack-surface discovery, inventory normalization, risk triage and reporting.

## Safety and scope

Only run active checks against assets you own or have explicit written authorization to test. The default pipeline is passive-only; active checks require `--include-active`. Scheduled scans are passive-only and disabled until explicitly configured. Heuristic scores are triage aids, not CVSS scores or confirmed vulnerabilities. See `docs/00-legal-and-ethics.md` and `docs/04-safe-execution.md`.

## Quick start

```bash
make setup
cp .env.example .env
make run DOMAIN=example.com
```

## Platform features

- TOML configuration and environment-based API credentials.
- Structured JSON Lines logs and SQLite scan history.
- Canonical asset deduplication, source provenance and confidence-aware scoring.
- Interactive offline dashboard and executive/technical report exports.
- Snapshot retention and added/removed/changed asset comparison between scans.
- Persistent remediation queue with owners, due dates, workflow states and audit trail.
- Authenticated web console with admin/analyst/viewer roles, CSRF protection and secure session cookies.
- Optional cron scheduler for explicitly configured, passive-only targets.
- Docker Compose scanner, web console and opt-in scheduler services.
- DefectDojo-compatible export; upload remains explicitly opt-in.

## CLI

```bash
make run DOMAIN=example.com
make run-active DOMAIN=example.com # written authorization required
make history
make work-items
make test
```

## Web console

Initialize the database, create an administrator and start the local console:

```bash
make setup
python3 scripts/web_platform.py init-db
python3 scripts/web_platform.py create-user --username admin --role admin --email admin@example.com
export AST_WEB_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
make web
```

Open `http://127.0.0.1:8000`. Create analyst and viewer accounts with the same `create-user` command. For TOTP MFA, generate a Fernet key with `python3 scripts/web_platform.py mfa-key`, store it as `AST_MFA_FERNET_KEY`, then run `python3 scripts/web_platform.py mfa-enroll --username admin` and add the printed provisioning URI to an authenticator app. The enrollment command also displays ten one-time recovery codes; store them offline, because each can be used only once. Administrator accounts always require MFA; set `AST_MFA_REQUIRED=1` to require MFA for all accounts. Re-enroll users if the encryption key is rotated; retain the key in a secret manager and back it up securely.

For self-service password recovery, create accounts with a verified contact email (`create-user --email user@example.com`) and configure `AST_PUBLIC_BASE_URL` (HTTPS), `AST_SMTP_HOST`, `AST_SMTP_PORT`, `AST_SMTP_FROM`, and optional SMTP username/password and STARTTLS settings. Users can request a reset from the sign-in page; the response is generic to reduce account enumeration, and the email link expires after 30 minutes. Tokens are stored hashed and are single-use. The operator-mediated `password-reset-token` / `password-reset` commands remain available as a break-glass recovery path. Login attempts are throttled independently by account and source IP (and by account/IP pair): five failures in a 15-minute window trigger a 15-minute lockout. Only admins and analysts can update remediation items; viewers are read-only. For remote deployment, terminate HTTPS at a trusted reverse proxy, set `AST_COOKIE_SECURE=1`, use a strong secret, and restrict network access. Do not expose the Flask development server to the internet.

## Scheduled scans

Edit `[scheduler]` in `config/toolkit.toml`, set `enabled = true`, add only authorized DNS names to `targets`, and set a cron expression/timezone. Then start with `make scheduler` or Docker Compose profile `scheduled`. The scheduler refuses to start without both configuration and explicit `--enable`; it never invokes active checks. For PostgreSQL tenant-aware scheduling, use `make scheduler-tenant` instead, set `AST_DATABASE_URL`, `AST_SCHEDULER_USER_ID`, and `AST_SCHEDULER_ORGANIZATION_ID`, and configure `tenant_output_directory`. Each target must have an active grant in that organization; each successful run stores an immutable tenant inventory snapshot and a PostgreSQL scan record. The legacy scheduler remains SQLite-backed and is not a substitute for this tenant-aware runner.

## Docker Compose

```bash
mkdir -p reports
sudo chown -R 10001:10001 reports
make docker-build
docker compose run --rm scanner scripts/run_pipeline.py example.com
export AST_WEB_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
docker compose run --rm scanner scripts/web_platform.py init-db
docker compose run --rm scanner scripts/web_platform.py create-user --username admin --role admin
docker compose up -d web
```

The web console binds to localhost by default. Configure TLS/reverse proxy and secure cookies before remote use.

## Vulnerability-management integration

Create a local DefectDojo Generic Findings Import payload with `platform_core.py export-defectdojo`. Configure an HTTPS URL, enable the integration, set API token and engagement environment variables, and explicitly pass `--send` to upload. No network request is made during export or dry-run.

## Jira and ServiceNow tickets

Both integrations are disabled by default. Configure the provider URL/project and environment-based credentials in `config/toolkit.toml` and `.env`. Preview first with `python scripts/ticket_integrations.py jira` or `python scripts/ticket_integrations.py servicenow`; actual ticket creation requires the explicit `--apply` flag. Use `--item-id ID` to limit the operation. A local provider/work-item mapping prevents repeat creation after a successful response. Explicit HTTP 429 responses receive bounded `Retry-After`/exponential backoff; network timeouts and provider 5xx responses are marked `reconciliation_required` and are never automatically replayed because the provider may already have created the ticket. An operator must reconcile the provider record before retrying. A local attempt reservation also blocks concurrent duplicate submissions. Grant only the provider permissions needed to create the selected issue/incident type, and protect/rotate credentials.

## Outputs\n
`reports/data/` raw collection outputs; `reports/reports/` inventory, dashboard and reports; `reports/snapshots/` timestamped scan inventories; `reports/scan-history.sqlite3` scan lifecycle; `reports/platform.sqlite3` users, remediation items and audit events; `reports/toolkit.jsonl` structured logs.

Python 3.11+ is required. Run `make test` for unit, workflow and syntax checks.

## PostgreSQL migration and tenant security preview

The `migrations/postgres/` scripts and `scripts/postgres_store.py` provide an initial PostgreSQL schema, checksum-verified migration runner, organization membership checks, authorized-target checks, and row-level security policies. Run `AST_DATABASE_URL=postgresql://... python -m scripts.postgres_store migrate` with a migration role. The application role must be a separate non-owner role with no `BYPASSRLS`; grant only required table privileges. The CI PostgreSQL job tests RLS using a restricted role. **This is a staged backend foundation, not yet a replacement for the existing SQLite application services**: do not set production `AST_DATABASE_URL`, migrate production data, or claim multi-tenant operation until the remaining service, scan-history, web-session, scheduler, and ticket paths are ported and end-to-end tests pass. Keep the existing SQLite configuration for runtime use meanwhile.

A guarded initial data transfer path is available for rehearsals. First make offline copies of both SQLite databases, then run `make sqlite-export`; the resulting JSON snapshot contains row counts and per-table SHA-256 checksums and is written with owner-only permissions. Treat it as a sensitive backup because it contains password hashes and encrypted MFA secrets; separately preserve the exact `AST_MFA_FERNET_KEY` securely, or enrolled users will need MFA re-enrollment after restore. Apply the PostgreSQL migrations to a **fresh, empty** destination, take a PostgreSQL backup, inspect the snapshot, then run `AST_DATABASE_URL=postgresql://... make sqlite-import` (or `make sqlite-import AST_DATABASE_URL=...`). Import refuses non-empty destination tables and verifies checksums before writing. Retain the original SQLite files unchanged; rollback is to keep using those originals or restore the PostgreSQL backup, not to reverse destructive writes. The CI PostgreSQL job exercises this import against a clean database.


### PostgreSQL runtime services (staged)

The next adoption layer is available in `scripts/postgres_services.py`. It
provides membership-checked, RLS-scoped work-item reads/updates and audit writes,
plus scan creation guarded by an organization-specific authorized-target grant.
The PostgreSQL integration tests exercise these functions with the restricted
non-owner application role. This is an application service boundary, not yet a
complete runtime cutover: Flask login/MFA, the scanner lifecycle, shared inventory,
scheduler and ticket adapters still use SQLite. Do not configure PostgreSQL as
the live application backend until the remaining rollout checklist in
`docs/08-postgresql-tenant-isolation-roadmap.md` is complete.


### PostgreSQL authentication repository (staged)

PostgreSQL-native auth/session primitives are available in `scripts/postgres_auth.py`.
They cover hashed one-time reset tokens, session-epoch invalidation, serialized login
throttling, MFA secret storage, one-time recovery codes and verified organization
membership discovery. They are integration-tested using the restricted PostgreSQL
application role. Flask authentication still uses SQLite; do not mix these stores
or switch the live web backend until the complete request/session adapter is ready.
