# Platform operations and deployment

## Identity and access

Initialize the platform DB and create users with `scripts/web_platform.py create-user`. Roles are:
- **admin:** full workspace access; manage accounts using the CLI.
- **analyst:** view scans and update remediation work items.
- **viewer:** read-only access.

Passwords are hashed using Werkzeug's password hashing implementation. Sign-in failures and password-reset requests use separate hashed-identity throttles, so reset traffic cannot lock out sign-in. The web console requires `AST_WEB_SECRET_KEY` (at least 32 characters), uses HTTP-only/SameSite cookies, CSRF protection and security response headers. It binds to localhost by default. For remote use, put it behind HTTPS, set `AST_COOKIE_SECURE=1`, use a strong unique secret and restrict inbound access. Rotate secrets and disable departed users operationally.

## Historical inventory and change tracking

Each completed inventory is stored as `reports/snapshots/<scan-id>.json`. The next scan for the same target compares its normalized asset set and writes `reports/reports/delta.json` with added, removed and risk-changed assets. Snapshots can contain sensitive metadata; define retention and backups.

## Remediation workflow

Candidates scoring 40+ are synchronized into `reports/platform.sqlite3` without overwriting their workflow state. Analysts/admins can assign an owner, due date and state: `new`, `triaged`, `in_progress`, `accepted_risk`, `resolved`, or `dismissed`. Updates are appended to the audit log. These remain candidate findings until independently validated.

## Scheduled scans

The scheduler is opt-in. Add explicitly authorized domains to `scheduler.targets`, configure a cron expression and timezone, set `scheduler.enabled = true`, then run `python scripts/scheduler.py --enable`. It invokes passive pipeline mode only. Use a dedicated long-running process manager and monitor its logs in production.

## Docker deployment

The image runs as non-root UID 10001. Ensure the host `reports/` bind mount is writable by that UID. Compose exposes the web service only on 127.0.0.1 by default. Set `AST_WEB_SECRET_KEY` before starting the web service. Use a TLS reverse proxy for remote access; never expose the built-in development server directly.

## Operations and data

SQLite files, logs, snapshots and exports may contain confidential asset metadata. Restrict filesystem permissions, encrypt backups, define retention periods and exclude generated reports from source control. Back up the platform database before upgrades. CI runs unit tests and Python syntax checks; container build and live deployment should also be validated in the target environment.


## Retention controls

Retention is disabled by default. Set `[retention].enabled = true` and review the default windows (90 days for snapshots, 30 days for JSONL logs, 365 days for scan history). `python scripts/retention.py` is dry-run only; `python scripts/retention.py --apply` performs deletions. Malformed JSONL lines are preserved because their age cannot be established. Back up databases and snapshots before applying a new policy.

## Health, metrics and alerts

`/healthz` checks both the platform database and scan-history database. `/metrics` requires `AST_METRICS_TOKEN` as a Bearer token and reports aggregate scan counts plus the mean duration of up to 500 recent completed scans. Do not publish metrics endpoints without network restrictions and token rotation. Set `AST_ALERT_WEBHOOK_URL` to send JSON notifications for failed scheduled scans; use a private HTTPS receiver and protect the URL as a secret.

## Remaining production blockers

The current application remains single-workspace and SQLite-backed. PostgreSQL needs a versioned schema migration and a tested dual-backup/rollback procedure. Tenant isolation must be enforced at every query and at target authorization boundaries, not just by adding an organization field. MFA, login throttling and secure password-reset tokens must be implemented before internet-facing use. Jira/ServiceNow integrations need provider-specific OAuth/API credential handling, idempotency, retry policy and an operator-approved ticket-creation mode. The CI Docker build validates image construction, but does not replace staging deployment, restore drills, load testing, TLS/reverse-proxy validation or incident-response exercises.


### Remote session-cookie guard

The web console accepts only `AST_COOKIE_SECURE=0` or `AST_COOKIE_SECURE=1`. When `AST_WEB_HOST` is set to a non-loopback address (for example, `0.0.0.0`), application startup is blocked unless `AST_COOKIE_SECURE=1`. Remote deployments must terminate TLS at a trusted reverse proxy and must not expose the built-in development server directly. Keep `AST_COOKIE_SECURE=0` only for local HTTP development; the example environment file is not a production configuration.
