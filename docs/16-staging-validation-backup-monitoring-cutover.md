# Staging validation, backup, monitoring and cutover runbook

This runbook is an operator checklist, not evidence that a staging or production
environment has been changed. Complete it against a disposable PostgreSQL
instance and then a staging environment before any production rollout.

## 1. Existing controls and repository test coverage

The repository already includes:
- PostgreSQL tenant membership, session-epoch and RLS enforcement, with
  cross-organization denial tests.
- Durable tenant scan queue tests for idempotent enqueue, authorized targets,
  cancellation, lease expiry, stale-token fencing, retry exhaustion and
  another tenant being unable to list, claim or finish a job.
- Queue executor unit tests, plus worker-side process termination when its
  lease is lost or cancelled.
- TOTP MFA enrollment, one-time recovery codes, session invalidation,
  password-reset token expiry/single-use and persistent login throttling.
- Jira and ServiceNow outbox handlers, stable correlation markers,
  ambiguous-write reconciliation and mocked provider contract tests.
- SQLite snapshot import and checksum verification tests.
- PostgreSQL custom-format backup, SHA-256 verification and guarded restore.

Run the focused suite locally with the same PostgreSQL 16 major version as CI:

```sh
make test
python -m unittest discover -s tests -p 'test_postgres_tenants.py' -v
python -m unittest discover -s tests -p 'test_postgres_scan_queue.py' -v
python -m unittest discover -s tests -p 'test_postgres_scan_queue_worker.py' -v
python -m unittest discover -s tests -p 'test_postgres_scan_queue_metrics.py' -v
python -m unittest discover -s tests -p 'test_postgres_auth.py' -v
python -m unittest discover -s tests -p 'test_postgres_ticket_providers.py' -v
python -m unittest discover -s tests -p 'test_sqlite_migration.py' -v
```

The PostgreSQL tests require both `AST_DATABASE_URL` (migration/admin DSN)
and `AST_TEST_DATABASE_URL` (restricted application-role DSN). Use disposable
databases only. Never point tests at production.

## 2. Two-tenant staging acceptance

Provision two independent organizations, two normal test users and two
separate service principals. Give each organization a different authorized
test target. Store each principal token in its own root-owned environment
file. Do not share a token or database superuser DSN between workers.

Record evidence for each test:
1. Tenant A can enqueue, list, claim and finish its own authorized scan.
2. Tenant B cannot list, claim, cancel, read or finish Tenant A's job.
3. Tenant A cannot enqueue an unapproved target or an active scan unless the
   target and mode were explicitly authorized.
4. Reusing an idempotency key with a different target or mode is rejected.
5. Cancelling a leased job causes its worker heartbeat to fail and the
   scanner process group to terminate.
6. Stop a worker during a scan, restart it, and verify the expired lease is
   reclaimed with a new token. The old token must not persist or complete.
7. Force retry exhaustion and verify the job becomes dead-lettered.
8. Confirm that no scanner child process inherits database URLs, service
   tokens, scheduler tokens or credentials-directory settings.
9. Verify that artifact paths and queue metrics contain no cross-tenant data.

Repeat with concurrent workers for each tenant and representative authorized
passive scans. Active scans require explicit written authorization and should
be tested only against controlled targets. Capture logs, queue state before
and after, process termination evidence, and the CI run URL. A passing unit
test is not a substitute for these staging checks.

## 3. Encrypted PostgreSQL backups

Install PostgreSQL client tools and the `age` utility on the backup host.
Create a dedicated `ast-backup` account and virtual environment at
`/opt/ast/venv` (or set `AST_PYTHON` to the approved interpreter). Ensure the
account can read the installed application but can write only to the backup
directory. Create `/var/backups/ast/postgres` owned by `ast-backup:ast-backup`
with mode `0700`. Create a root-owned
`/etc/ast/backup.env` (mode `0600`) containing:

```sh
AST_DATABASE_URL=postgresql://<backup-role>:<password>@<db-host>:5432/<database>
AST_BACKUP_AGE_RECIPIENT=<age1-public-recipient>
AST_BACKUP_AGE_IDENTITY_FILE=/run/credentials/ast-backup/age-identity
AST_BACKUP_DIR=/var/backups/ast/postgres
AST_BACKUP_RETENTION_DAYS=30
```

Use a least-privilege backup role appropriate to your PostgreSQL version and
backup scope. The age public recipient is safe to use for encryption; keep
the corresponding private identity offline or in a separately controlled
recovery environment. Never commit the environment file or private identity.

Install the backup script and timer:

```sh
sudo install -m 0644 deploy/systemd/ast-postgres-backup.service /etc/systemd/system/ast-postgres-backup.service
sudo install -m 0644 deploy/systemd/ast-postgres-backup.timer /etc/systemd/system/ast-postgres-backup.timer
sudo chown -R ast-backup:ast-backup /var/backups/ast/postgres
sudo chmod 0700 /var/backups/ast/postgres
sudo systemctl daemon-reload
sudo systemctl enable --now ast-postgres-backup.timer
sudo systemctl start ast-postgres-backup.service
sudo systemctl status ast-postgres-backup.service
```

The scheduled wrapper calls the repository's existing
`scripts.postgres_encrypted_backup` implementation. It encrypts the PostgreSQL
custom-format dump with age before publishing the final archive and SHA-256
sidecar. Plaintext staging files are created in a private temporary directory
and removed on exit. Completed encrypted archives older than the configured
retention period are pruned. After verifying each local archive and checksum sidecar, copy encrypted
archives to an independent off-host location with object-lock/immutability
where available using the existing
`scripts.postgres_offsite_backup` module and a configured rclone remote. It
uploads only `.age` archives and checksum sidecars, uses immutable remote copy
semantics, and downloads/verifies the remote copy. A local backup alone does
not protect against host loss or ransomware.

For a restore rehearsal, provide the recovery identity through the secret
manager and run `python -m scripts.postgres_encrypted_backup verify --backup
<archive>` followed by `python -m scripts.postgres_encrypted_backup restore
--backup <archive> --confirm-target <disposable-db>
--allow-destructive-restore`. Restore only to a disposable database and
validate schema, tenant counts and application behavior. Do not test restore
against production. Record measured RPO/RTO and the restore operator.

This is a logical backup workflow, not continuous WAL archiving or point-in-time
recovery. Configure and test WAL/PITR separately if the business RPO requires
it. Database dumps do not include tenant worker artifact directories; back
those up separately if they are required for investigations or reporting.

## 4. Tenant worker artifact retention

The worker writes each attempt to a separate directory below
`/var/lib/ast/tenant-queue/<tenant>`. Retention defaults to 30 days in the
systemd template. The pruning script is intentionally dry-run by default and
only considers immediate child directories matching the worker's
`*-attempt-*` naming convention beneath one tenant directory.

Before enabling the timer, inspect a dry run:

```sh
AST_ARTIFACT_ROOT=/var/lib/ast/tenant-queue/tenant-a \
AST_ARTIFACT_RETENTION_DAYS=30 \
  bash deploy/scripts/prune_tenant_worker_artifacts.sh --dry-run
```

After confirming that retention, legal hold and incident-response requirements
are satisfied, install and enable the tenant-specific service/timer:

```sh
sudo install -m 0644 deploy/systemd/ast-tenant-artifact-retention@.service /etc/systemd/system/ast-tenant-artifact-retention@.service
sudo install -m 0644 deploy/systemd/ast-tenant-artifact-retention@.timer /etc/systemd/system/ast-tenant-artifact-retention@.timer
sudo systemctl daemon-reload
sudo systemctl enable --now ast-tenant-artifact-retention@tenant-a.timer
```

Repeat for each tenant. Do not run the apply command against a shared or
unverified path. Retention must be aligned with legal holds, incident
investigations and the encrypted artifact backup policy.

## 5. Queue monitoring

The metrics exporter authenticates with a tenant-bound service principal and
emits only aggregate lifecycle counts, oldest queued age, expired leases and
dead-letter count. It does not expose target names, job IDs or organization
identifiers. Install the node_exporter textfile collector and configure its
collector directory as `/var/lib/node_exporter/textfile_collector`.

Ensure the textfile collector directory is writable by the metrics service
account and readable by node_exporter (use a dedicated shared group or ACL;
do not make the directory world-writable). For each tenant, install and enable
the metrics timer:

```sh
sudo install -m 0644 deploy/systemd/ast-scan-queue-metrics@.service /etc/systemd/system/ast-scan-queue-metrics@.service
sudo install -m 0644 deploy/systemd/ast-scan-queue-metrics@.timer /etc/systemd/system/ast-scan-queue-metrics@.timer
sudo systemctl daemon-reload
sudo systemctl enable --now ast-scan-queue-metrics@tenant-a.timer
```

Example Prometheus alert expressions (choose thresholds to match measured
service objectives):

```promql
ast_scan_queue_oldest_queued_seconds > 900
ast_scan_queue_expired_leases > 0
ast_scan_queue_jobs{status="dead"} > 0
node_systemd_unit_state{name="ast-tenant-scan-worker@tenant-a.service",state="failed"} == 1
```

Enable node_exporter\'s systemd collector (or an equivalent host agent) for the
systemd alert above. Also monitor restart counts and worker uptime from the
host supervisor.
Monitor worker process restarts, scan duration, disk usage, database
connection saturation and redacted failure logs. Alert on a sustained queue
age threshold, unexpected dead-letter growth, repeated lease loss and worker
restart loops. Metrics are per tenant; do not aggregate across tenants
unless the monitoring system's access controls explicitly permit it.

## 6. MFA, throttling and ticket integration release checks

MFA, recovery codes, password reset and login throttling are implemented;
this release should validate configuration rather than introduce a second
authentication implementation. Before staging sign-off:
- Set and securely back up `AST_MFA_FERNET_KEY`; verify administrators are
  enrolled and `AST_MFA_REQUIRED=1` is set if all users must use MFA.
- Test a real authenticator enrollment, recovery-code single use, failed
  enrollment, session invalidation and key-rotation recovery procedure.
- Configure HTTPS, secure cookies, SMTP delivery and the public reset URL.
  Verify generic reset responses, one-time expiry and account/IP throttling.
- Verify rate-limit state persists across web process restart and that
  operational break-glass recovery is audited.

Jira and ServiceNow PostgreSQL outbox providers are implemented. Keep
`AST_ENABLE_TICKET_WRITES` unset in staging until provider sandbox
credentials and scopes are approved. Test dry-run/preview paths, successful
create, HTTP 429, ambiguous timeout, reconciliation, duplicate correlation
markers and dead-letter handling. Enable external writes only with an explicit
operator change and an approved rollback/pause procedure.

## 7. SQLite-to-PostgreSQL cutover evidence

The importer has checksum verification and CI coverage, but production
reconciliation requires source and destination files plus a tenant ownership
mapping. Do not infer organization ownership from target names. For each
source database:
1. Freeze writes and make a read-only, access-controlled source copy.
2. Export a checksum-verified SQLite snapshot with the migration utility.
3. Assign every legacy user, work item, audit record and scan-history row to
   an approved organization; quarantine ambiguous records for manual review.
4. Import into a clean PostgreSQL staging database and reconcile per-table
   row counts, canonical checksums, foreign keys and tenant assignments.
5. Run tenant-negative tests and compare user-visible scan history, inventory,
   work items, exports and audit events.
6. Take and verify an encrypted PostgreSQL backup, rehearse restore and record
   measured RPO/RTO.
7. Obtain owner approval, freeze writes, execute the cutover, monitor, and keep
   the SQLite source read-only through the agreed rollback window.

Do not delete or modify the authoritative SQLite source as part of the initial
cutover. A release is complete only when deployment inventory proves that no
live process still opens the retired SQLite files and rollback evidence is
signed off.

## 8. Sign-off record

Capture: environment name; commit SHA; CI run URL; database version; tenant
IDs in the restricted evidence system; service-principal names (never tokens);
test timestamps; backup checksum; restore result; measured RPO/RTO; retention
policy; alert destinations; owner approvals; rollback decision. Keep the
record in the organization's approved change-management system, not in a
public repository.
