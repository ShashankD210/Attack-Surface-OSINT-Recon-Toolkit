# PostgreSQL cutover backup, restore, and rollback rehearsal

## Status and safety boundary

This is an operational runbook, not evidence that a rehearsal has been performed. No production database is contacted by repository CI or by these instructions. The Flask application remains SQLite-backed until the unified adapter, route-level regression suite, data migration, backup/restore rehearsal, and deployment approval are complete.

Use a disposable staging environment with synthetic or appropriately protected data. Never point the rehearsal restore target at production. Treat dumps as secrets: they include password hashes, MFA ciphertext, recovery-code hashes, reset-token hashes, and operational/audit records.

## Preconditions

- A staging source PostgreSQL database and a separate empty restore database.
- `pg_dump`, `pg_restore`, `psql`, and a PostgreSQL client compatible with the server major version.
- A restricted application role for runtime verification and a separate migration/backup operator role.
- A documented owner, change window, write-freeze procedure, and recovery contact.
- A verified encrypted backup destination with retention and access controls.
- The current SQLite platform and scan-history databases retained read-only until the rollback decision window closes.

Do not run a restore against a database containing data. Prefer a newly created database with a unique rehearsal name. Confirm source and destination database names and hosts independently before executing any destructive command.

## 1. Capture a consistent backup

For a rehearsal source:

```sh
umask 077
export PGSSLMODE=verify-full
pg_dump --format=custom --no-owner --no-acl \
  --file="postgres-rehearsal-$(date -u +%Y%m%dT%H%M%SZ).dump" \
  "$AST_DATABASE_URL"
sha256sum postgres-rehearsal-*.dump
pg_restore --list postgres-rehearsal-*.dump > backup-contents.txt
```

Store the dump and checksum manifest in the approved encrypted backup location. Do not commit dump files, credentials, connection strings, or manifests containing sensitive host details to Git.

Record the source server version, database name, dump timestamp, migration versions/checksums, and row counts for users, organizations, memberships, work_items, scans, audit_events, and authentication-token tables.

## 2. Restore into a disposable database

Set `AST_REHEARSAL_RESTORE_DSN` to a newly created empty database. Verify it is not the source or production database before proceeding.

```sh
pg_restore --exit-on-error --no-owner --no-acl \
  --dbname="$AST_REHEARSAL_RESTORE_DSN" \
  postgres-rehearsal-YYYYMMDDTHHMMSSZ.dump
```

If roles and grants are managed separately, recreate only the required staging roles and grants from reviewed infrastructure-as-code. Never restore production secrets or reuse a superuser as the application role.

## 3. Verify restored data and tenant isolation

- Compare source and restored row counts for every application table.
- Compare stable, deterministic checksums for exported business records where timestamps/sequence metadata do not make raw physical dumps incomparable.
- Verify foreign keys and unique constraints.
- Verify each tenant-owned record has a valid organization and that all migrated legacy records belong to the intended legacy workspace.
- Verify migration checksums using the repository migration runner.
- Run the PostgreSQL integration suite with `AST_DATABASE_URL` set to the migration/operator DSN and `AST_TEST_DATABASE_URL` set to the restricted non-owner application DSN.
- Exercise viewer, analyst, and admin permissions; cross-tenant identifier guessing; inactive memberships; expired target grants; stale session epochs; and RLS with the restricted application role.
- Confirm the application role is not a table owner, superuser, or `BYPASSRLS`.
- Verify audit records and authentication security state, including session epochs, MFA state, and single-use recovery/reset tokens.

A successful `pg_restore` alone is not a successful rehearsal.

## 4. Rehearse rollback

On staging only:

1. Record a known-good SQLite snapshot and its SHA-256 checksum before cutover.
2. Freeze writes and record the final migration/export watermark.
3. Restore the PostgreSQL backup to a second disposable database and complete the verification above.
4. Simulate a failed health check or tenant-isolation gate. Do not expose the candidate PostgreSQL adapter to users.
5. Confirm the application remains on the previous SQLite backend and can reopen the retained SQLite snapshot without schema or integrity errors.
6. Compare critical SQLite row counts and sample records with the pre-rehearsal manifest.
7. Record elapsed recovery time, data-loss window, operator actions, and any manual reconciliation needed.

If any writes are accepted on PostgreSQL after cutover, switching the Flask environment variable back to SQLite is not a valid rollback by itself. First freeze writes, export/reconcile every committed change, prove the destination SQLite state is consistent, and obtain an explicit rollback decision. Do not dual-write to both stores.

## 5. Evidence required before production approval

Attach a rehearsal report (not database dumps) containing:

- source/restore environment identifiers with secrets removed;
- backup checksum and restore completion time;
- migration versions and checksums;
- before/after row counts and reconciliation results;
- RLS and role-matrix test results;
- session-epoch invalidation test results;
- measured recovery time and data-loss window;
- rollback outcome and unresolved issues;
- approval from the database owner, application owner, and deployment owner.

Production cutover remains blocked until all evidence is reviewed and explicit deployment approval is recorded. The current repository change does not alter production settings, run migrations, create backups, or perform a restore.