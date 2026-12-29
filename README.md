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
- Structured JSON Lines logs, legacy SQLite history, and a tenant-scoped PostgreSQL runtime option.
- Canonical asset deduplication, source provenance and confidence-aware scoring.
- Interactive offline dashboard and executive/technical report exports.
- Snapshot retention and added/removed/changed asset comparison between scans.
- Persistent remediation queue with owners, due dates, workflow states and audit trail.
- Authenticated web console with admin/analyst/viewer roles, CSRF protection, secure session cookies, MFA and password recovery; select the legacy SQLite or tenant-scoped PostgreSQL backend explicitly.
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

Edit `[scheduler]` in `config/toolkit.toml`, set `enabled = true`, add only authorized DNS names to `targets`, and set a cron expression/timezone. Then start with `make scheduler` or Docker Compose profile `scheduled`. The scheduler refuses to start without both configuration and explicit `--enable`; it never invokes active checks. For PostgreSQL tenant-aware scheduling, use `make scheduler-tenant` instead, set `AST_DATABASE_URL`, `AST_SCHEDULER_USER_ID`, and `AST_SCHEDULER_ORGANIZATION_ID`, and configure `tenant_output_directory`. Each target must have an active grant in that organization; each successful run stores an immutable tenant inventory snapshot and a PostgreSQL scan record. The legacy scheduler remains SQLite-backed and is not a substitute for this tenant-aware runner. For PostgreSQL deployments, use the separate systemd scheduler and service-principal configuration documented in `docs/14-postgres-operations-and-integrations.md`.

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

Both integrations are disabled by default. The legacy CLI supports preview-first operation and requires `--apply` for ticket creation. The PostgreSQL outbox worker additionally requires `AST_ENABLE_TICKET_WRITES=1` (or `true`, `yes`, `on`) before it authenticates or claims pending events. Configure provider credentials through protected secret files or the deployment secret manager; never commit credentials. Preview the legacy CLI with `python scripts/ticket_integrations.py jira` or `python scripts/ticket_integrations.py servicenow`; actual legacy CLI ticket creation requires the explicit `--apply` flag. Use `--item-id ID` to limit the operation. A local provider/work-item mapping prevents repeat creation after a successful response. Explicit HTTP 429 responses receive bounded `Retry-After`/exponential backoff; network timeouts and provider 5xx responses are marked `reconciliation_required` and are never automatically replayed because the provider may already have created the ticket. An operator must reconcile the provider record before retrying. A local attempt reservation also blocks concurrent duplicate submissions. Grant only the provider permissions needed to create the selected issue/incident type, and protect/rotate credentials.

## Outputs\n
`reports/data/` raw collection outputs; `reports/reports/` inventory, dashboard and reports; `reports/snapshots/` timestamped scan inventories; `reports/scan-history.sqlite3` scan lifecycle; `reports/platform.sqlite3` users, remediation items and audit events; `reports/toolkit.jsonl` structured logs.

Python 3.11+ is required. Run `make test` for unit, workflow and syntax checks.

## PostgreSQL runtime and tenant security

A PostgreSQL-backed Flask runtime is available and selected explicitly with
`AST_WEB_BACKEND=postgres`. Set `AST_DATABASE_URL` to the PostgreSQL
application-role DSN and provide `AST_WEB_SECRET_KEY` (at least 32 random
characters). For remote access, terminate TLS at a trusted reverse proxy and
set `AST_COOKIE_SECURE=1`. The PostgreSQL adapter uses authenticated session
epochs and verified active organization memberships; protected tenant
operations establish tenant context and service methods repeat the checks in
their own transactions. Keep the application role separate from the migration
role, without table ownership or `BYPASSRLS`.

Run schema migrations as a separate deployment step using the approved
migration role:

```bash
AST_DATABASE_MIGRATOR_URL="$AST_DATABASE_MIGRATOR_URL" python -m scripts.postgres_store migrate
AST_WEB_BACKEND=postgres make web
```

Do not enable automatic schema migration from the web process in production.
The PostgreSQL adapter currently includes tenant-scoped work-item and scan
views/updates, workspace selection, MFA and recovery, throttling, password
reset, tenant-admin membership operations, and protected inventory JSON/CSV
and scan CSV exports. Inventory exports validate canonical content hashes and
CSV exports neutralize spreadsheet-formula prefixes. The adapter does not
currently provide a tenant-scoped PDF download endpoint; file-based PDF
generation utilities are not automatically tenant-safe.

### PostgreSQL background services

The PostgreSQL scheduler and outbox worker use separate tenant-bound,
non-human service principals. Provision them with
`scripts.postgres_service_identity`, mount their tokens as protected systemd
credentials, and deploy the units under `deploy/systemd/`. Never reuse a
human administrator credential for background services. External Jira and
ServiceNow writes remain disabled until `AST_ENABLE_TICKET_WRITES` is
explicitly enabled; queued events are retained while disabled.

### SQLite migration and legacy boundary

SQLite remains available for explicit legacy/local operation and as the source
for the guarded migration workflow. It has **not** been removed from every CLI,
reporting, retention, and background utility. Do not point PostgreSQL mode at
SQLite files or assume every command automatically follows
`AST_WEB_BACKEND`. Inventory each remaining SQLite consumer before retiring
the legacy backend.

For a migration rehearsal, make offline copies of both SQLite databases and
run `make sqlite-export`. The snapshot contains row counts and per-table
SHA-256 checksums and must be treated as sensitive because it contains password
hashes and encrypted MFA secrets. Apply PostgreSQL migrations to a fresh,
empty destination, take a PostgreSQL backup, inspect the snapshot, then run
`AST_DATABASE_URL=postgresql://... make sqlite-import`. Import refuses
non-empty destination tables and verifies checksums before writing. Retain the
original SQLite files unchanged; rollback is to continue using those originals
or restore the PostgreSQL backup, not to reverse destructive writes.

### Backup and restore

For encrypted backup artifacts, use
`python -m scripts.postgres_encrypted_backup` with an age recipient and a
secret-manager-mounted identity file (mode 0600). Keep the identity separate
from the backup destination. The wrapper encrypts a custom-format PostgreSQL
dump, writes a SHA-256 sidecar, verifies ciphertext and archive structure, and
requires both `--allow-destructive-restore` and an exact
`--confirm-target` database name for restore. The original
`scripts.postgres_backup` utility produces an unencrypted archive; do not
upload that archive to offsite storage unless an approved encryption layer is
applied.

CI covers unit tests, syntax, Compose configuration, production container
build, restricted-role PostgreSQL tenant isolation, PostgreSQL runtime and
provider mocks, SQLite snapshot import, and a disposable PostgreSQL backup /
restore rehearsal. CI does not validate live SMTP/Jira/ServiceNow credentials,
cloud IAM, offsite retention, key escrow, production data migration, staging
cross-tenant denial, or measured RPO/RTO. Complete those gates in the target
environment before production cutover.


## Multi-platform staging deployments

Deployment and acceptance blueprints for AWS, Azure, Google Cloud and VPS environments are documented in [`docs/17-multi-platform-staging.md`](docs/17-multi-platform-staging.md). The manual platform-selectable acceptance workflow requires a protected `staging-aws`, `staging-azure`, `staging-gcp` or `staging-vps` GitHub Environment and runs a bounded GET-only probe; it does not provision cloud resources.

The provider-neutral release sequence, rollback gates, required evidence and infrastructure-as-code safety requirements are documented in [`docs/18-staging-release-and-rollback.md`](docs/18-staging-release-and-rollback.md).


## Infrastructure templates

Reviewable Terraform backup-storage baselines for AWS, Azure and Google Cloud
are available under `infra/`. Provider-side encryption is an additional layer;
application backup archives must remain client-side age-encrypted. Templates are
not applied automatically. See [`infra/README.md`](infra/README.md) for
prerequisites, private connectivity, state management and approval requirements.
The VPS deployment blueprint remains documented in
[`docs/17-multi-platform-staging.md`](docs/17-multi-platform-staging.md).
