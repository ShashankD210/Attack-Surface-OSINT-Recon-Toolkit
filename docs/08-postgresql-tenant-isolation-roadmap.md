# PostgreSQL and tenant-isolation implementation plan

## Assessment (2026-12-28)

The current platform is not ready to switch its database URL to PostgreSQL or to serve multiple organizations. The platform persistence layer in `scripts/platform_services.py`, authentication helpers in `scripts/auth_security.py`, scan history in `scripts/platform_core.py`, and ticket mappings in `scripts/ticket_integrations.py` use SQLite-specific connections, DDL, conflict clauses, and row semantics. The web console reads a single shared inventory file and does not resolve an organization membership for the signed-in user. Merely adding a PostgreSQL container or a `DATABASE_URL` would create a misleading, non-functional deployment setting.

This document records the safe implementation sequence. SQLite remains the supported backend until all persistence call sites have been moved behind the same database abstraction and the migration tests pass.

## Target architecture

- PostgreSQL 16+ is the production/concurrent backend; SQLite remains the local-development backend.
- A single configured connection factory is the only way application code obtains a database connection. It owns placeholder adaptation, transaction behavior, row mapping, connection pooling, and health checks. No feature module may open a raw SQLite connection.
- Versioned, forward-only migrations are applied before web/worker startup. Each migration is recorded with an immutable version and checksum. Startup fails closed if the database is behind, has an unknown migration, or a checksum differs.
- A documented backup/restore process and a dry-run SQLite export/import command precede any production cutover. Import validates row counts and deterministic per-table checksums; it never deletes the source SQLite file.
- PostgreSQL CI uses a real service container and tests migrations from an empty database, upgrades from a representative legacy SQLite export, rollback by restore, and concurrent writes/reads.

## Tenant security model

- Add `organizations`, `organization_memberships`, and `authorized_targets` with foreign keys and unique constraints.
- Membership roles are constrained to `admin`, `analyst`, and `viewer`. A user may belong to multiple organizations, but every request resolves one active organization from a server-side membership check.
- Add non-null `organization_id` to work items, scan records, inventory/assets, audit events, integration mappings, and provider credential references. Use composite unique keys and foreign keys so references cannot cross organizations.
- Backfill existing records into a single explicitly named legacy organization. Do not infer tenant ownership from user input or target strings.
- Enforce PostgreSQL row-level security (RLS) on every tenant-owned table. The request/worker transaction sets the organization context using a transaction-local setting; the application role must not own tables or have `BYPASSRLS`. Use `FORCE ROW LEVEL SECURITY` and test with the actual restricted application role.
- Every service method accepts a trusted organization context and includes tenant scope in reads, writes, updates, deletes, exports, and integration operations. RLS is defense in depth, not a replacement for application authorization.
- Inventory files and scan outputs must move to organization-scoped storage paths or object-store keys with authorization at retrieval time. The current shared `inventory.json` cannot be exposed in a multi-tenant deployment.

## Safe rollout sequence

1. **Database abstraction and migration runner:** introduce the shared connection/transaction interface, migration ledger and checksums. Preserve current SQLite behavior with compatibility tests.
2. **PostgreSQL support:** port every schema and query (including auth, scan history, ticket links, retention and scheduler paths); add PostgreSQL service CI and concurrency tests. Do not advertise PostgreSQL as supported before this step passes.
3. **Tenant schema and backfill:** add organization and membership records, tenant foreign keys, deterministic legacy-tenant backfill, and RLS policies. Test RLS using a non-owner role.
4. **Application enforcement:** bind each authenticated session to a verified organization membership; scope every service method, web route, API, background task, export, and integration. Remove direct shared inventory access.
5. **Negative security tests:** verify cross-tenant enumeration, object-ID substitution, update/delete, exports, scan history, ticket mappings, background jobs, and storage reads are denied. Test users with multiple memberships and membership revocation.
6. **Operational migration:** take a verified backup, run import in dry-run mode, compare counts/checksums, rehearse restore, then cut over behind a feature flag with monitoring and a rollback window.

## Current deployment guidance

- Keep `AST_PLATFORM_DB=reports/platform.sqlite3` and the existing SQLite deployment until steps 1–4 are complete.
- Do not set a PostgreSQL URL, add a PostgreSQL service to production Compose, or expose a multi-tenant mode as a supported feature yet. A database container alone does not make the existing code PostgreSQL-compatible.
- Keep the web console on a private network, use HTTPS at a trusted reverse proxy, set secure cookies, and keep MFA encryption keys and provider credentials in a secret manager.
- The current login throttling, MFA and operator-mediated reset improvements are useful controls, but self-service email reset and session rotation/security review remain outstanding.
- Jira/ServiceNow adapters are opt-in. Live tenant validation, retry/reconciliation for ambiguous provider timeouts, and concurrency-safe idempotency remain outstanding.

## Acceptance gate

The PostgreSQL/tenant backlog is not complete until the full test matrix above passes in CI and a staging restore/cutover rehearsal has been signed off. A successful SQLite unit-test run alone is insufficient evidence.
