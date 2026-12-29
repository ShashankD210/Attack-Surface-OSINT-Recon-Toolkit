# SQLite consumer inventory and retirement plan

## Scope and decision

This is a source-level inventory of direct SQLite access found in the repository
during the PostgreSQL runtime audit. It is not proof that every dynamically
loaded module, deployment script, operator workstation, or external integration
has been inspected. SQLite must not be removed until each live caller is migrated
and its data has been reconciled.

The PostgreSQL Flask adapter is a separate request path selected with
`AST_WEB_BACKEND=postgres`. Do not mix a SQLite connection into a PostgreSQL
request. Keep the legacy SQLite mode available for local development and
rollback until the acceptance gates below are met.

## Direct consumers found

| Component | Observed SQLite use | Classification | Migration decision |
| --- | --- | --- | --- |
| `scripts/platform_services.py` | Opens the platform database for legacy users, work items, audit and integration state | Legacy Flask/local runtime | Do not point this module at a PostgreSQL DSN. Continue using PostgreSQL auth/services/repository modules in PostgreSQL mode. Retire only after local compatibility and data migration are proven. |
| `scripts/platform_core.py` | `ScanHistory` opens the scan-history SQLite file | Legacy scan-history and local pipeline | PostgreSQL adapter reads scans through `postgres_services`; remaining CLI/pipeline callers need an explicit backend decision and parity tests before retirement. |
| `scripts/run_pipeline.py` and `scripts/scheduler.py` | Pipeline lifecycle and remediation sync still use SQLite-backed adapters | Legacy local CLI/background runtime | A shared fail-closed guard now rejects PostgreSQL backend selection or a PostgreSQL `AST_PLATFORM_DB` DSN before scan writes or scheduler startup. Tenant-bound worker identity and authorized-target grant support remain required for cutover. |
| `scripts/retention.py` | Opens scan-history SQLite and deletes old scan rows when apply mode is enabled | Legacy retention CLI | PostgreSQL deployments are now explicitly refused by this CLI; use `scripts/postgres_retention.py` for tenant-scoped scans and inventory snapshots. |
| `scripts/ticket_integrations.py` | Resolves `AST_PLATFORM_DB` and invokes SQLite-backed integration persistence | Legacy standalone ticket CLI | PostgreSQL deployments are now explicitly refused by this CLI; use the tenant-bound PostgreSQL outbox/provider daemon. Retain only for offline SQLite workspaces. |
| `scripts/sqlite_migration.py` | Reads SQLite source files and exports/imports verified snapshots | Migration utility | Intentionally retain. It is a one-way migration/import tool, not a production runtime consumer. |

Other references to SQLite are expected in tests, local Compose configuration,
documentation, fixtures, and migration code. Search results should be reviewed
against the current default branch before treating a reference as executable
runtime behavior.

## Safe retirement sequence

1. **Freeze scope:** capture all entry points, cron/systemd units, Compose
   commands, pipeline invocations and operator scripts that call the modules
   above. Record which SQLite database files are authoritative.
2. **Choose data ownership:** map each legacy platform user, work item, audit
   record and scan-history row to an organization. Do not infer tenant ownership
   from target names or client-supplied organization IDs.
3. **Migrate platform data:** use the checksum-verified SQLite snapshot importer
   and reconcile source/target row counts, canonical hashes, foreign keys,
   organization membership and tenant ownership.
4. **Migrate scan history and retention:** add tenant-aware PostgreSQL retention
   operations with bounded batches, audit records, dry-run default and
   per-organization retention policy. Preserve legal/incident holds.
5. **Migrate pipeline writes:** run the authenticated `scripts.postgres_scan_queue_worker` for each tenant-bound service principal. The worker claims only that tenant's jobs, renews and fences leases, executes each pipeline in a unique artifact directory, and writes inventory/remediation through tenant-aware PostgreSQL APIs. Its internal pipeline mode skips SQLite scan-history and remediation writes. Keep the legacy CLI fail-closed guard and offline SQLite mode until staging acceptance and operational rollback evidence are complete.
6. **Migrate ticket automation:** direct all multi-tenant ticket work through
   the PostgreSQL outbox. Keep external writes disabled until sandbox contract
   and reconciliation tests pass.
7. **Prove parity:** run concurrent scan writes/reads, retention dry-run/apply,
   export checks, provider idempotency and cross-tenant negative tests against
   a disposable PostgreSQL 16 instance and then staging.
8. **Cut over and rollback:** freeze writes, take an encrypted backup, reconcile
   counts and hashes, switch entry points, monitor, and retain the previous
   SQLite files read-only until the rollback window expires.

## Current status

- PostgreSQL web routes, tenant services, outbox worker and scheduler are
  implemented in separate PostgreSQL modules.
- The tenant-scoped PDF inventory endpoint (`GET /reports/inventory.pdf`) is merged in PR #57 and covered by route-guard and adapter tests.
- Tenant-aware PostgreSQL scan-history and inventory-snapshot retention is implemented by migration `0009_tenant_retention.sql` and `scripts/postgres_retention.py`, with dry-run default, bounded deletion, per-organization policy, legal hold and audit records. The old SQLite retention and standalone ticket CLIs now fail closed when `AST_WEB_BACKEND=postgres`.
- A tenant-bound PostgreSQL scan-worker API is available in `scripts/postgres_scan_worker.py`. It authenticates a service-principal token, derives the user and organization from the database, and delegates start/finish/list operations to the existing session-epoch, membership, RLS and authorized-target checks. Its restricted-role integration suite runs in CI.
- The tenant-bound scan worker exposes APIs to persist checksum-verified inventory snapshots and idempotently sync risk-qualified remediation work items. The queue executor now wires these APIs to claimed subprocess jobs; the worker derives tenant and target from the service-principal identity and running scan, and uses the existing session-epoch, membership, authorized-target and RLS checks.
- A durable tenant-scoped PostgreSQL scan queue is available in migration `0010_tenant_scan_jobs.sql` and `scripts/postgres_scan_queue.py`. It provides tenant-scoped enqueue/list/cancel, idempotency keys, `FOR UPDATE SKIP LOCKED` claiming, expiring leases, lease-token fencing, heartbeat, bounded retry and dead-letter handling. Restricted-role integration tests cover authorization, tenant isolation, idempotency, cancellation, lease expiry and stale-token rejection.
- `scripts/postgres_scan_queue_worker.py` now consumes one tenant's queue using its service-principal token. It renews leases, terminates the scanner process group if the lease is lost/cancelled or the job exceeds its time limit, isolates artifacts and pipeline logs per attempt, and persists inventory snapshots and remediation work items through the tenant-bound worker APIs. `scripts/run_pipeline.py --tenant-worker` is restricted to this worker environment and skips local scan-history and remediation writes. Worker execution remains opt-in; no scheduler or production process was switched automatically.
- The ordinary legacy `scripts/run_pipeline.py` CLI still uses SQLite `ScanHistory` and `platform_services.sync_work_items`; only the authenticated queue-worker mode skips those local writes. Full CLI/background SQLite retirement is **not complete**. The pipeline and scheduler retain their fail-closed guard when PostgreSQL runtime mode or a PostgreSQL platform DSN is configured. Run the queue worker explicitly with `AST_SCAN_WORKER_TOKEN`, `AST_DATABASE_URL`, and `python -m scripts.postgres_scan_queue_worker`; use one service principal per tenant and do not reuse a human credential.
- No live staging database was available for tenant-data reconciliation.
- No SQLite data was deleted or modified as part of this audit.
- No RPO/RTO, staging isolation, provider credential, or production cutover
  claim is made by this document.

## Required evidence before closing the migration

- Complete caller/entry-point inventory with owners and deployment references.
- Source-to-target row counts and checksums, including organization assignment.
- Successful restricted-role PostgreSQL integration suite.
- Two-organization staging tests for read, update, export, scan and retention
  denial, including stale session and revoked service-principal cases.
- Verified backup restore, rollback approval and measured RPO/RTO.
- A release proving no production process still opens the retired SQLite files.


## Queue worker operations

The queue executor is opt-in and is not started by the web process. Provision a dedicated service principal scoped to one organization, store its token as `AST_SCAN_WORKER_TOKEN`, and set `AST_DATABASE_URL` to the restricted PostgreSQL application-role DSN. Then run:

```sh
python -m scripts.postgres_scan_queue_worker --once
python -m scripts.postgres_scan_queue_worker --worker-id worker-a --output-root /var/lib/ast/tenant-queue
```

The first command claims at most one job; the second polls continuously. Run separate worker processes and tokens for separate tenants. Active scans are executed only for jobs explicitly enqueued with mode `active`. Artifacts and logs are retained under a per-attempt directory and need an operator-defined retention/backup policy. Before production use, validate cancellation, worker restart, lease expiry, disk quotas, process limits and two-tenant isolation in staging. The worker does not provision credentials, enable the scheduler, change deployment environment variables, or migrate live SQLite data.
