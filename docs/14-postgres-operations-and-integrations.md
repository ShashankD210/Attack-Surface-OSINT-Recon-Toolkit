# PostgreSQL operations, integrations and deployment

## Implemented runtime components

- PostgreSQL outbox handlers create Jira Cloud issues and ServiceNow incidents.
- Each event uses a stable correlation marker. Ambiguous POST outcomes are reconciled with provider GET requests; multiple matches are treated as errors.
- HTTP 429 responses receive bounded retries. Network failures and server errors from POST are ambiguous and are never blindly replayed.
- Credentials are resolved from environment variables or files in AST_CREDENTIALS_DIR, supporting secret-manager-mounted files and systemd credentials.
- scripts.postgres_outbox_daemon continuously polls one tenant and is intended to run under a process supervisor.
- PostgreSQL Flask mode includes tenant-scoped inventory JSON and CSV downloads, scan CSV exports, and tenant-admin user membership operations.
- Scheduled inventory snapshot writes bind the current PostgreSQL session epoch.
- scripts.postgres_backup provides custom-format backups, SHA-256 verification, archive validation, and explicitly guarded restore.
- deploy/systemd/ast-postgres-outbox.service supplies restart-on-failure and process hardening.

## Worker deployment

Provision an outbox-worker service principal for exactly one organization as described below. Place AST_DATABASE_URL and AST_WORKER_TOKEN in protected systemd credential files under /etc/ast/secrets; keep /etc/ast/worker.env for non-secret settings only. Install the systemd unit and run:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now ast-postgres-web ast-postgres-outbox ast-tenant-scheduler
sudo systemctl status ast-postgres-web ast-postgres-outbox ast-tenant-scheduler
journalctl -u ast-postgres-outbox -f
```

The worker and scheduler authenticate using separate tenant-bound non-human service principals. Create the identities using a privileged migration connection:

```sh
AST_DATABASE_MIGRATOR_URL="$AST_DATABASE_MIGRATOR_URL" \
  python -m scripts.postgres_service_identity create --name outbox-worker --organization-id "$ORG_UUID"
AST_DATABASE_MIGRATOR_URL="$AST_DATABASE_MIGRATOR_URL" \
  python -m scripts.postgres_service_identity create --name tenant-scheduler --organization-id "$ORG_UUID"
```

Each command prints a high-entropy token once. Put the outbox token in a protected secret file named `AST_WORKER_TOKEN` and the scheduler token in `AST_SCHEDULER_TOKEN`; never save the output in source control or ordinary logs. Install `deploy/systemd/ast-tenant-scheduler.service` and `deploy/systemd/ast-postgres-web.service` as well as the outbox worker unit. Set `AST_WEB_BACKEND=postgres`, `AST_WEB_HOST` and `AST_COOKIE_SECURE=1` in `/etc/ast/web.env`; the web unit loads the database, Flask signing, MFA and SMTP credentials through systemd credentials. Set `scheduler.tenant_output_directory = "/var/lib/ast/tenant-scheduled"` in `/etc/ast/config.toml`, because the scheduler service runs with a read-only application tree and may write only under `/var/lib/ast`. The service identity is bound to one organization and its analyst membership. Revoke it with `python -m scripts.postgres_service_identity revoke --id "$PRINCIPAL_UUID"` using the migration DSN. Revocation also disables its backing non-interactive user and invalidates its session epoch.


## PostgreSQL administrator MFA enrollment

PostgreSQL administrators are required to use TOTP MFA. Enroll each account
with the one-time operator CLI after creating the user and before handing over
the account:

```sh
AST_DATABASE_MIGRATOR_URL="$AST_DATABASE_MIGRATOR_URL" \
AST_MFA_FERNET_KEY="$AST_MFA_FERNET_KEY" \
  python -m scripts.postgres_mfa_admin --username "$USERNAME"
```

The operator must have the approved migration/administration DSN and the
Fernet key available through the deployment secret manager. The command
displays an authenticator provisioning URI, requires a valid live TOTP code
before making any database change, then atomically enables MFA, replaces the
user's recovery-code hashes, and increments the session epoch once. It prints
the ten one-time recovery codes only after the transaction commits. Deliver
the URI through a private enrollment channel and store recovery codes in the
approved password manager; never capture terminal output in logs or tickets.
If TOTP confirmation fails, no MFA state is changed. Re-enrollment invalidates
all existing sessions and replaces the prior recovery codes.

## External ticket write safety gate

External Jira and ServiceNow ticket creation is disabled by default. The
outbox daemon leaves pending events untouched until an operator explicitly
sets `AST_ENABLE_TICKET_WRITES=1` in its protected non-secret environment
configuration and restarts the worker. Accepted opt-in values are `1`,
`true`, `yes`, and `on` (case-insensitive). Any other or missing value
keeps dispatch disabled. This gate applies to the background provider daemon;
it does not delete or claim pending outbox records. Use the staging provider
accounts and verify create/reconcile behavior before enabling the gate in
production. Disable it again to pause external ticket writes without losing
queued events.

## Provider credential names

Jira: AST_JIRA_BASE_URL, AST_JIRA_EMAIL, AST_JIRA_API_TOKEN, AST_JIRA_PROJECT_KEY.

ServiceNow: AST_SERVICENOW_BASE_URL, AST_SERVICENOW_USERNAME, AST_SERVICENOW_PASSWORD.

Provider payloads must include asset_type, asset_value, target, risk_score and assessment. Use a deterministic dedupe_key per provider/work item. Materialize secrets as read-only files named after these variables and set AST_CREDENTIALS_DIR to the containing directory. Environment variables remain supported for development. Never commit credentials.

## Backup, restore and rollback rehearsal

Use `pg_dump` and `pg_restore` client tools matching the PostgreSQL server major version. Create a private backup directory (mode 0700) on encrypted storage and ensure it is covered by the organization's retention policy. The backup CLI creates a PostgreSQL custom-format archive and a SHA-256 sidecar:

\`\`\`sh
install -d -m 0700 /var/backups/ast
python -m scripts.postgres_backup backup --output /var/backups/ast/pre-deploy.dump
python -m scripts.postgres_backup verify --backup /var/backups/ast/pre-deploy.dump
\`\`\`

The CLI refuses to restore unless both \`--allow-destructive-restore\` and an exact \`--confirm-target\` database name are supplied. Restore into a new or explicitly approved target first; do not point it at production as a routine deployment step:

\`\`\`sh
python -m scripts.postgres_backup restore --backup /var/backups/ast/pre-deploy.dump --confirm-target ast_restore_rehearsal --allow-destructive-restore
\`\`\`

CI creates a disposable PostgreSQL backup, validates its checksum/archive, restores it to a separate disposable database and checks the migration ledger. This is an automated restore rehearsal, not evidence of a production backup, encrypted offsite retention, or a staging RTO/RPO test.

For a release rollback, stop writers, preserve a fresh backup, redeploy the last known-good application image, and use the database rollback/restore plan approved for that release. Prefer forward-compatible additive migrations; never manually delete schema objects or reverse a migration that may have committed data. If schema restoration is required, restore to a separate database, validate tenant counts and checksums, then perform a controlled connection cutover. Record measured backup age, RPO, restore duration/RTO, row counts, and tenant-isolation checks.

## Remaining acceptance work

- Bind and rotate the newly implemented service-principal tokens in the deployment secret manager, then validate revocation and restart behavior in staging.
- Review/migrate any remaining report/PDF/download routes and user-administration operations outside the PostgreSQL adapter before declaring the entire Flask surface complete. SQLite remains an explicit legacy backend; do not mix SQLite persistence into PostgreSQL requests.
- Validate scheduler and worker execution using separate service principals and enforce dedicated least-privilege DB grants in staging.
- Bind a concrete cloud secret-manager provider and IAM/workload identity in the target environment. The file-mount contract is implemented; cloud account credentials are not embedded.
- Validate SMTP, Jira and ServiceNow credentials in isolated staging, including create/reconcile behavior, cross-tenant denial, worker restart and credential rotation.
- Rehearse encrypted/offsite backup retention, restore, migration and rollback in staging. The CLI currently produces an unencrypted archive; store it only on encrypted storage or wrap it with the organization's approved encryption tooling. Run migration and rollback rehearsal in staging with the approved migration role (migration 0007 requires a superuser or BYPASSRLS owner for its SECURITY DEFINER membership helper). Capture RPO/RTO, backup age, restore duration and validation output.
