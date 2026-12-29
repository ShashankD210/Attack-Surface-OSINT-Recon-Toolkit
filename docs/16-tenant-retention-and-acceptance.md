# PostgreSQL tenant retention and external acceptance checklist

## Tenant-aware retention

Apply migration `0009_tenant_retention.sql` before using the PostgreSQL retention CLI. Each organization receives a default policy when first accessed: 365 days of scan history and 90 days of inventory snapshots. Only organization admins may change the policy. Retention runs require an authenticated user ID, current session epoch and organization membership; analysts/admins may preview or apply. Viewers are denied.

Preview (no deletion):

```sh
python -m scripts.postgres_retention --organization-id "$ORG_UUID" \
  --user-id "$OPERATOR_USER_ID" --session-epoch "$CURRENT_SESSION_EPOCH"
```

Set per-organization retention and legal hold:

```sh
python -m scripts.postgres_retention --organization-id "$ORG_UUID" \
  --user-id "$OPERATOR_USER_ID" --session-epoch "$CURRENT_SESSION_EPOCH" \
  --scan-history-days 365 --inventory-snapshot-days 90 --legal-hold on
```

After reviewing the preview, apply bounded deletion explicitly:

```sh
python -m scripts.postgres_retention --organization-id "$ORG_UUID" \
  --user-id "$OPERATOR_USER_ID" --session-epoch "$CURRENT_SESSION_EPOCH" \
  --apply --batch-size 250 --max-batches 20
```

The maximum work per invocation is 20,000 rows per table. Each run is tenant-scoped under forced RLS, writes an audit event, and honors the legal-hold flag. A legal hold prevents both scan and snapshot deletion. Audit events, work items and integration-outbox records are deliberately not deleted by this first implementation. Re-run preview after a bounded run if the result reports `truncated`. The legacy `scripts.retention` CLI remains for local SQLite/offline use only and must not be used for PostgreSQL tenants.

## Worker artifact retention and legal holds

The systemd artifact-retention timer prunes filesystem attempt directories,
which are separate from the PostgreSQL scan-history/snapshot retention tables.
The shell pruner now fails closed on legal-hold marker files:

- Create `.legal-hold` directly under a tenant artifact root to protect every
  attempt for that tenant.
- Create `.legal-hold` inside an individual `*-attempt-*` directory to
  protect only that attempt's evidence.
- A marker is honored whether it is a regular file or a symlink. The pruner
  never removes marked attempts. The tenant-wide marker stops the run before
  any candidate is processed.

The filesystem marker is an operational protection, not an automatic
replication of the PostgreSQL `organization_retention_policies.legal_hold`
field. The legal/compliance owner must ensure that setting or releasing a
database legal hold is accompanied by creating/removing the corresponding
tenant-root marker. For case-specific holds, create an attempt-level marker.
Do not remove a marker until the hold owner has approved release and the
evidence inventory has been reconciled. Keep the marker management action in
the approved audit/change system; do not store case details in the marker.

Example operator workflow (run as the approved tenant artifact owner):

```sh
# Protect all tenant artifacts while a tenant-wide hold is active.
install -m 0600 /dev/null /var/lib/ast/tenant-queue/tenant-a/.legal-hold

# Or protect one evidence attempt only.
install -m 0600 /dev/null \
  /var/lib/ast/tenant-queue/tenant-a/<scan-id>-attempt-<n>/.legal-hold

# Preview first; apply only after reviewing the output and hold register.
AST_ARTIFACT_ROOT=/var/lib/ast/tenant-queue/tenant-a \
  bash deploy/scripts/prune_tenant_worker_artifacts.sh --dry-run
AST_ARTIFACT_ROOT=/var/lib/ast/tenant-queue/tenant-a \
  bash deploy/scripts/prune_tenant_worker_artifacts.sh --apply
```

The pruner's artifact base defaults to `/var/lib/ast/tenant-queue`; tests may
override it with `AST_ARTIFACT_BASE` for isolated temporary directories.
The tenant root must remain exactly one directory below that base. The new
unit tests exercise dry-run, apply, tenant-wide hold, attempt-specific hold
and path-boundary rejection. This is a filesystem guardrail, not proof that
the deployment's marker register matches every legal/compliance system.


## Staging acceptance gates (must be run against an isolated staging URL)

The bounded probe uses GET only and requires `--confirm-staging`. It checks health, login, dashboard, metrics and the tenant PDF export; it does not authenticate or download private report content:

```sh
python -m scripts.staging_acceptance_probe "$AST_STAGING_BASE_URL" --confirm-staging
```

For two-tenant RLS checks, run the PostgreSQL integration suite with separate restricted application and migration DSNs. The integration tests create synthetic organizations and exercise membership-denied operations, cross-tenant reads/updates and retention deletion boundaries. A CI pass is not a substitute for a staging run with the actual staging roles, policies and data shape.

## Manual staging acceptance workflow

The GitHub Actions workflow `.github/workflows/staging-acceptance.yml` provides
a manually dispatched, bounded, GET-only smoke probe. Before first use, create
the GitHub Actions environment named `staging` and configure required
reviewers/deployment protection, restrict who may deploy to it, and store no
production credentials in that environment. Dispatch the workflow with the
HTTPS staging base URL and the explicit staging-confirmation checkbox enabled.
The probe sends 40 requests at concurrency 4 to the documented safe paths;
it does not log in, submit forms, mutate data, create tickets or send email.
A successful run is only a route/header/health smoke result, not two-tenant
RLS, worker load, provider, backup/restore, or RPO/RTO acceptance. Those
separate gates still require the staging database and sandbox credentials.
Do not run it against production or third-party targets.

## Jira, ServiceNow and SMTP

Use dedicated non-production Jira and ServiceNow projects/instances and test-only credentials mounted through `AST_CREDENTIALS_DIR`. Keep `AST_ENABLE_TICKET_WRITES` unset/false until create, duplicate-marker reconciliation, ambiguous POST recovery, redaction, worker restart and token/password rotation have been observed. The PostgreSQL outbox handlers and their mocked contract tests do not prove live provider connectivity.

SMTP must be tested with a dedicated staging mailbox and controlled recipient. Verify STARTTLS/certificate validation, sender authorization, delivery, bounce handling and credential rotation. Do not send test mail to real users. No live SMTP/provider test is claimed by repository CI.

## Encrypted backup, offsite retention and RPO/RTO

Use `scripts.postgres_encrypted_backup` for encrypted archives; do not upload the plaintext archive produced by `scripts.postgres_backup`. The target storage provider remains unselected. Configure an approved encrypted offsite destination, immutable retention, access separation and recovery-key escrow in the deployment environment. Verify a recovery identity from a separately controlled location before relying on the archive.

Record, for each staging restore rehearsal: backup timestamp and age, ciphertext and sidecar checksums, source/target database versions, restore start/end, validation duration, tenant row counts/checksums, migration ledger, and operator approval. Calculate observed RPO from the age of the newest restorable backup at the simulated failure point and RTO from restore start to validated service readiness. Do not set an SLA from CI timings.

## Cloud workload identity

The secret provider is still undecided. Keep the existing systemd credential-file contract until the deployment owner chooses a provider and supplies a staging account. Then add provider-specific workload identity as a separate deployment module, preserving the existing credential names. No provider SDK, cloud identity, offsite destination or live secret rotation is enabled by this change.


## Generic offsite transfer for encrypted backups

When an approved offsite destination is selected, the optional `rclone` adapter can transfer an existing age-encrypted archive and its checksum sidecar. Configure the rclone remote and credentials outside the repository (for example, a protected systemd credential/config file), and set `AST_BACKUP_OFFSITE_DESTINATION` to a remote path such as `vault:ast/postgres`:

```sh
python -m scripts.postgres_offsite_backup upload \
  --backup /var/backups/ast/staging.dump.age
python -m scripts.postgres_offsite_backup verify-remote \
  --filename staging.dump.age
```

The adapter verifies the local archive before upload, uses rclone's immutable-copy option to avoid replacing existing remote objects, downloads the remote ciphertext and sidecar to a private temporary directory, and runs the age identity plus `pg_restore --list` verification against that remote copy. It never uploads a plaintext dump. The rclone configuration, remote IAM, object lock/immutability, lifecycle expiry, cross-region replication and recovery-key escrow remain deployment-owned and must be validated with the selected storage provider. This is an integration capability, not evidence that an offsite target is configured or that a retention policy is active.


## External provider and SMTP preflight

Once sandbox credentials are mounted, run the read-only provider identity checks against the dedicated Jira/ServiceNow test instances and SMTP sandbox:

```sh
python -m scripts.external_service_preflight --provider all --confirm-sandbox
```

This checks Jira's current-user endpoint, ServiceNow's read-only user-table endpoint, and SMTP TLS/authentication. It does not create tickets or send mail. To send one explicit SMTP test to a controlled staging mailbox, use:

```sh
python -m scripts.external_service_preflight --provider smtp \
  --confirm-sandbox --send-test-email --recipient "$AST_STAGING_MAILBOX"
```

The SMTP delivery result means the SMTP server accepted the message, not that the recipient inbox or downstream delivery was verified. The script prints only status/error types and never prints credential values. Provider create/reconcile tests still require the existing mocked CI contract suite plus an approved sandbox work item and live correlation lookup; no provider calls are made by CI.
