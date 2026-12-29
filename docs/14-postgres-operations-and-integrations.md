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

CI creates both a disposable custom-format PostgreSQL backup and an age-encrypted archive using an ephemeral CI-only identity, verifies the encrypted checksum and archive structure, restores it to a separate disposable database, and checks the migration ledger. This exercises encryption/decryption and guarded restore in CI, but is not evidence of a production backup, encrypted offsite retention, recovery-key escrow, immutable storage, or a staging RTO/RPO test.

For a release rollback, stop writers, preserve a fresh backup, redeploy the last known-good application image, and use the database rollback/restore plan approved for that release. Prefer forward-compatible additive migrations; never manually delete schema objects or reverse a migration that may have committed data. If schema restoration is required, restore to a separate database, validate tenant counts and checksums, then perform a controlled connection cutover. Record measured backup age, RPO, restore duration/RTO, row counts, and tenant-isolation checks.

## Remaining acceptance work

- Bind and rotate the newly implemented service-principal tokens in the deployment secret manager, then validate revocation and restart behavior in staging.
- Review/migrate any remaining report/PDF/download routes and user-administration operations outside the PostgreSQL adapter before declaring the entire Flask surface complete. SQLite remains an explicit legacy backend; do not mix SQLite persistence into PostgreSQL requests.
- Validate scheduler and worker execution using separate service principals and enforce dedicated least-privilege DB grants in staging.
- Bind a concrete cloud secret-manager provider and IAM/workload identity in the target environment. The file-mount contract is implemented; cloud account credentials are not embedded.
- Validate SMTP, Jira and ServiceNow credentials in isolated staging, including create/reconcile behavior, cross-tenant denial, worker restart and credential rotation.
- Rehearse encrypted/offsite backup retention, restore, migration and rollback in staging. The original `scripts.postgres_backup` CLI still produces a plaintext archive; use the age-encrypted `scripts.postgres_encrypted_backup` wrapper for encrypted artifacts. Run migration and rollback rehearsal in staging with the approved migration role (migration 0007 requires a superuser or BYPASSRLS owner for its SECURITY DEFINER membership helper). Capture RPO/RTO, backup age, restore duration and validation output.

## Encrypted PostgreSQL backup archives

For offsite backups, use the age-encrypted backup wrapper instead of uploading
the plaintext custom-format archive produced by `scripts.postgres_backup`.
Install a pinned, organization-approved `age` release on the backup operator
host. Configure the public recipient as non-secret deployment configuration;
mount the matching age identity file through the secret manager with mode
0600. The private identity must never be committed or placed in the archive
repository.

Example:

```sh
export AST_DATABASE_URL="$AST_STAGING_DATABASE_URL"
export AST_BACKUP_AGE_RECIPIENT="age1..."
export AST_BACKUP_AGE_IDENTITY_FILE="/run/credentials/ast-backup/age-identity"
python -m scripts.postgres_encrypted_backup backup --output /var/backups/ast/staging.dump.age
python -m scripts.postgres_encrypted_backup verify --backup /var/backups/ast/staging.dump.age
python -m scripts.postgres_encrypted_backup restore \
  --backup /var/backups/ast/staging.dump.age \
  --confirm-target ast_restore_rehearsal --allow-destructive-restore
```

The encrypted wrapper requires a private backup directory and private identity
file. It publishes the ciphertext and checksum sidecar with atomic, no-clobber
hard links so concurrent backup jobs cannot silently replace an existing
artifact; if sidecar publication fails, it removes the just-published archive.
Verification requires a canonical 64-character SHA-256 digest and a sidecar
filename matching the selected archive before decrypting to a temporary private
directory for `pg_restore --list`. Identity symlinks and group/other-accessible
identity files are rejected. Restore remains single-transaction and explicitly
confirmed. Temporary plaintext is removed when the command exits. The SHA-256 sidecar detects accidental/tampered ciphertext but is not a
signature; protect the backup destination and sidecar with the same access
controls. Retain the decryption identity separately from the backup destination
and test key rotation by keeping an approved recovery identity available for
the retention period.

This implementation supplies encryption at rest for the archive. It does not
configure an offsite destination, cloud workload identity, retention policy,
immutable storage, or key escrow. Those require the target cloud account and
deployment configuration. Record the storage provider, region, retention
period, key identifier/version, backup timestamp, ciphertext checksum, restore
duration, and measured RPO/RTO in the staging evidence register. Never report
an RPO/RTO until measured in a controlled restore exercise.

## Provider-neutral secret delivery

The deployment secret-management provider is intentionally undecided. Until the hosting platform and workload identity are selected, use the provider-neutral file contract and provisioning checklist in `docs/15-provider-neutral-secret-management.md`. The PostgreSQL web, outbox, and tenant scheduler systemd units run `scripts.check_runtime_secrets` as `ExecStartPre`; startup fails closed if required mounted credential files are missing or have unsafe file types/permissions. This preflight does not authenticate to external services or validate cloud IAM. Keep provider-specific SDKs, IAM policies, and provisioning automation outside application request paths.

## Remaining external acceptance gates

- **Provider staging:** use dedicated Jira and ServiceNow sandbox projects and
  test-only credentials. Confirm create, duplicate-correlation reconciliation,
  retry behavior, redaction, token rotation, worker restart, and the default-off
  `AST_ENABLE_TICKET_WRITES` gate. Keep writes disabled until this is signed off.
- **Tenant staging:** run the restricted-role tenant isolation suite against
  the staging schema and exercise cross-tenant read/update attempts with two
  synthetic organizations, stale session epochs, revoked memberships, and
  service-principal revocation. Preserve sanitized denial evidence.
- **Legacy runtime:** audit the full route map and all report/PDF/download
  handlers. Keep SQLite as an explicit legacy backend until every route and
  background job is proven to dispatch consistently to PostgreSQL. Do not
  claim full SQLite retirement based only on the PostgreSQL adapter tests.
- **Cloud identity:** the provider is intentionally undecided. Until the
  deployment owner selects AWS, Azure, GCP, or a self-hosted Vault deployment,
  use the provider-neutral systemd `LoadCredential` interface already present
  in the web, scheduler, and outbox units. Mount each secret as a separate
  read-only credential file under `/run/credentials/<unit>/`, set
  `AST_CREDENTIALS_DIR` to that unit-specific directory, and keep non-secret
  settings in the corresponding `/etc/ast/*.env` file. Never put credentials,
  cloud access keys, or private keys in environment files, Compose files, or
  source control. When a provider is selected, implement its workload identity
  adapter as a separate deployment change and preserve the same credential
  names so application code does not become cloud-provider-specific.
- **Rollback:** rehearse migration and rollback in staging using separate
  migration and runtime roles. Freeze writes, verify the restored tenant counts
  and migration ledger, measure restore duration/data-loss window, and record
  operator approvals before production cutover.

## Legacy web/report surface audit

The current Flask entry point in `scripts/web_platform.py` dispatches
`AST_WEB_BACKEND=postgres` to `scripts/postgres_web_platform.py`; its SQLite
initialization path is used only when the explicit SQLite backend is selected.
The PostgreSQL adapter's current report/download routes are:

- `GET /reports/inventory.json`
- `GET /reports/inventory.csv`
- `GET /reports/scans.csv`
- `GET /reports/inventory.pdf` (WeasyPrint-backed, in-memory PDF generation from the same integrity-checked tenant snapshot)

All four are protected by the adapter's tenant-required decorator, use the
authenticated user's organization and session epoch, and set
`Cache-Control: no-store`. Inventory exports validate the stored canonical
content hash and asset count. CSV exports neutralize spreadsheet formula
prefixes. The PDF endpoint uses the authenticated tenant's latest integrity-checked
snapshot, escapes all report values, generates the PDF in memory, and returns
`Cache-Control: no-store`; it does not read shared filesystem report paths.
If WeasyPrint is unavailable, the endpoint returns HTTP 503 rather than falling
back to an unscoped file. Other PDF/report generation utilities such as `scripts/generate_single_pdf.py`,
`scripts/export_reports.py`, and `scripts/html_report.py` remain file-based
CLI/reporting utilities; they are not exposed as tenant-scoped PostgreSQL
download endpoints. Do not expose their generated files from a shared web
directory without adding tenant-bound artifact metadata, authorization,
retention and download tests.

The legacy SQLite Flask backend and SQLite scan-history storage remain
supported for explicit legacy/local operation. This audit does not establish
that every CLI or background utility has been migrated to PostgreSQL. Before
retiring SQLite, inventory all remaining SQLite consumers, decide which are
offline import/legacy tools versus live multi-tenant paths, and require each
live path to use tenant-bound PostgreSQL services. No SQLite runtime removal
or data deletion is part of this change.
