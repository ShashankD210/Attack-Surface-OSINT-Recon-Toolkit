# PostgreSQL runtime adoption and tenant isolation

## Current state

PR #11 established PostgreSQL schema migrations, RLS policies, tenant membership
and authorized-target primitives, plus a guarded SQLite export/import path. The
Flask console, authentication helpers, scan-history class, scheduler and ticket
integration CLI still use SQLite. The shared inventory JSON path is also not
tenant-isolated. Setting `AST_DATABASE_URL` does not switch those services.

## Added runtime service boundary

`scripts/postgres_services.py` is the first application-facing PostgreSQL
service layer. Every operation takes the authenticated user ID and selected
organization ID, verifies active membership through `tenant_connection`, and
runs under transaction-local RLS context. It provides tenant-scoped work-item
reads and updates, transactional audit events, tenant-authorized scan creation,
and tenant-scoped scan history. Work-item writes are restricted to organization
admins and analysts; scan creation requires an active, unexpired target grant.
Scan completion is now a one-way transition from `running` to a terminal state;
repeated completion attempts and cross-tenant updates are rejected.

CI executes these service tests using the restricted, non-owner `ast_app` role.
The service layer is intentionally not auto-selected by the Flask app yet: the
legacy authentication and scan pipeline are SQLite-specific, so silently
switching only part of the runtime would create split-brain state and misleading
security guarantees.

## Tenant-scoped inventory snapshot foundation

`migrations/postgres/0005_tenant_inventory.sql` adds an immutable JSONB inventory
snapshot table with forced row-level security. `scripts/postgres_inventory.py`
provides membership-checked save, list and retrieval operations; saves require an
active authorized-target grant and analyst/admin membership. Each snapshot stores
a canonical SHA-256 digest and asset count, both verified when read. Integration
tests exercise round-trips, checksum validation, unauthorized targets and
cross-tenant denial using the restricted non-owner application role.

This is a persistence boundary only: the Flask dashboard, report/export routes,
scanner and scheduler are not yet wired to these APIs. The existing shared
inventory JSON remains in use by the SQLite console and must not be represented
as tenant-isolated.

## Remaining rollout work (required before production)

1. Port user authentication, MFA, throttling and password-reset storage to a
   single PostgreSQL repository; preserve session-epoch invalidation.
2. Add organization selection to authenticated sessions, derived only from
   server-verified memberships; never accept a tenant ID as authorization.
3. Replace scan-history SQLite storage and pipeline lifecycle calls with the
   PostgreSQL scan service; require an authorized-target grant before both
   passive and active scans. Ensure scheduler jobs carry a verified tenant
   identity and cannot inherit a caller-supplied organization.
4. Replace the shared inventory JSON file with tenant-keyed inventory snapshots
   and enforce tenant scope on report/export/download paths.
5. Port Jira/ServiceNow mapping, reservation and audit operations to the same
   tenant transaction; provider calls need a durable outbox/reconciliation
   workflow and secrets-manager-backed credentials.
6. Rehearse migration with a production-like copy, verify counts/checksums,
   restore from backup, test tenant-crossing denial, then perform a controlled
   deployment with rollback.

Until all six steps and live SMTP/Jira/ServiceNow staging checks are complete,
keep SQLite as the active application backend and do not describe the console
as production multi-tenant.
