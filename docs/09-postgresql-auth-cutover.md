# PostgreSQL authentication and organization context

This phase adds `scripts/postgres_auth.py`, a PostgreSQL-native authentication
repository for user lookup, failed-login throttling, password reset, session
epoch validation, MFA-secret storage, single-use recovery codes, and active
organization membership discovery.

The functions use the existing PostgreSQL tables created by migrations
`0001_core.sql` and `0002_tenant_rls.sql`; no existing migration is edited.
Password-reset tokens are random, stored only as SHA-256 hashes, expire, and
are single-use. Password reset, MFA-secret changes, and recovery-code rotation
increment `users.session_epoch`, invalidating existing sessions after a
credential-security change. Failed-login updates serialize on the identity row
to avoid lost increments. Recovery-code consumption is a single conditional
UPDATE; recovery-code rotation validates that the account is active and
requires 1–10 distinct, nonblank codes. Password-reset token lifetimes are
bounded to 1–1,440 minutes. These input checks run before opening a database
connection, so malformed requests cannot mutate stored credentials.

The new integration suite uses the restricted, non-owner `ast_app` database
role and validates throttling, reset/session invalidation, recovery-code
single-use, MFA-secret storage, and organization membership scoping.

## Important rollout boundary

These APIs are not yet wired into Flask's request/session lifecycle. The Flask
console still uses SQLite for authentication and the platform DB. Do not set
the Flask database to PostgreSQL or run a mixed backend. The next step is a
single atomic backend adapter for login, MFA, reset, session validation,
organization selection, work items, and audit, followed by route-level tests.
## Fail-closed runtime guard

The Flask app now rejects `AST_WEB_BACKEND` values other than `sqlite` and
rejects PostgreSQL connection strings supplied as `AST_PLATFORM_DB`. This
prevents an operator from believing that the staged PostgreSQL auth repository
is already serving Flask requests. The guard is intentionally temporary:
remove or replace it only in the same change that wires login, MFA, reset,
session-epoch checks, organization selection, work items, and audit through
one coherent PostgreSQL request/session adapter with route-level regression
and tenant-isolation tests.
