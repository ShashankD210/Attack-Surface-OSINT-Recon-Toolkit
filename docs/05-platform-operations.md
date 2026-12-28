# Platform operations and deployment

## Identity and access

Initialize the platform DB and create users with `scripts/web_platform.py create-user`. Roles are:
- **admin:** full workspace access; manage accounts using the CLI.
- **analyst:** view scans and update remediation work items.
- **viewer:** read-only access.

Passwords are hashed using Werkzeug's password hashing implementation. The web console requires `AST_WEB_SECRET_KEY` (at least 32 characters), uses HTTP-only/SameSite cookies, CSRF protection and security response headers. It binds to localhost by default. For remote use, put it behind HTTPS, set `AST_COOKIE_SECURE=1`, use a strong unique secret and restrict inbound access. Rotate secrets and disable departed users operationally.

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
