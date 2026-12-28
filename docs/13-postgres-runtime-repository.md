# PostgreSQL runtime repository migration

`scripts/postgres_repository.py` is the unified dependency-injectable entry
point for the PostgreSQL authentication, tenant services and integration
outbox modules. Construct it with the PostgreSQL DSN and inject the instance
into runtime services rather than opening module-specific connections at route
call sites.

The facade exposes:
- User lookup, session epoch validation, login throttling, password reset,
  MFA secret and recovery-code operations.
- A single `authenticated_transaction(user_id, session_epoch, organization_id)`
  boundary that verifies the live user session and active organization
  membership before yielding a transaction-local RLS context.
- Tenant-scoped work item, scan and outbox operations.
- Tenant-admin user listing, creation and membership updates. Account-wide
  roles remain separate from organization membership roles; a tenant admin
  does not silently become a global administrator.

## Important cutover boundary

This repository facade is an incremental migration seam, **not a completed
Flask PostgreSQL cutover**. `scripts/web_platform.py` still uses SQLite for
request user/session lookup, login and password-reset orchestration, user
administration, health checks and work-item dashboard operations. Scan history
and metrics still use the legacy SQLite `ScanHistory` store. Do not set
`AST_WEB_BACKEND=postgresql` or point `AST_PLATFORM_DB` at a PostgreSQL DSN.
The existing fail-closed backend guard must remain in place until all those
routes and data stores have moved and PostgreSQL-backed Flask integration tests
pass.

Jira/ServiceNow still require a tenant-aware worker that claims outbox events,
calls provider APIs with managed credentials, and records delivered/retry/dead
states using the lease token. This facade provides the persistence operations
but does not send provider requests. SMTP delivery, recovery drills,
backup/restore rehearsal and load acceptance must be run in an isolated staging
environment with real operator-provided endpoints and credentials; CI cannot
substitute for those operational validations.

Run focused contract tests with:

```sh
python -m unittest tests.test_postgres_repository -v
```
