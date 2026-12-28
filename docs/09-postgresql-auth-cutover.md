# PostgreSQL authentication and organization context

This phase adds `scripts/postgres_auth.py`, a PostgreSQL-native authentication
repository for user lookup, failed-login throttling, password reset, session
epoch validation, MFA-secret storage, single-use recovery codes, and active
organization membership discovery.

The functions use the existing PostgreSQL tables created by migrations
`0001_core.sql` and `0002_tenant_rls.sql`; no existing migration is edited.
Password-reset tokens are random, stored only as SHA-256 hashes, expire, and
are single-use. Successful reset increments `users.session_epoch`, invalidating
previous sessions. Failed-login updates serialize on the identity row to avoid
lost increments. Recovery-code consumption is a single conditional UPDATE.

The new integration suite uses the restricted, non-owner `ast_app` database
role and validates throttling, reset/session invalidation, recovery-code
single-use, MFA-secret storage, and organization membership scoping.

## Important rollout boundary

These APIs are not yet wired into Flask's request/session lifecycle. The Flask
console still uses SQLite for authentication and the platform DB. Do not set
the Flask database to PostgreSQL or run a mixed backend. The next step is a
single atomic backend adapter for login, MFA, reset, session validation,
organization selection, work items, and audit, followed by route-level tests.
