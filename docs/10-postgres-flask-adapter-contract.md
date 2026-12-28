# Flask/PostgreSQL adapter cutover contract

## Status

This document defines the acceptance boundary for replacing the Flask console's
SQLite platform store with PostgreSQL. It is an implementation contract, not
authorization to change production configuration. The current Flask runtime
remains SQLite-backed; `AST_WEB_BACKEND=postgresql` must continue to fail
closed until every requirement below is implemented and tested together.

## Why the cutover must be atomic

The Flask request lifecycle currently reads and writes users, login throttles,
MFA state, password-reset tokens, session epochs, work items, and audit events
through SQLite services. The PostgreSQL auth and tenant repositories are
useful primitives, but switching only authentication would leave a split
security boundary: identity and authorization could be evaluated in one
database while remediation and audit writes occur in another.

The adapter must therefore be the single persistence boundary for all
security-sensitive Flask routes. Do not add a runtime mode that mixes SQLite
identity with PostgreSQL tenant data, or vice versa.

## Required adapter surface

Implement one explicit adapter (for example, `scripts/web_platform_store.py`)
with a stable interface for:

1. **Identity and credentials** — lookup by username and ID; active-state
   checks; password-hash verification inputs; last-login updates; account
   creation/administration where exposed.
2. **Authentication defenses** — account/source/pair throttling; atomic
   failure increments and lockout; successful-login counter clearing; MFA
   secret retrieval; TOTP/recovery-code verification and single-use recovery.
3. **Password recovery** — token issuance, hashed-at-rest storage, expiry,
   single-use consumption, password update, and session-epoch increment in
   one transaction. Do not return tokens from public routes or log them.
4. **Session lifecycle** — validate active user and session epoch on every
   authenticated request; invalidate all old sessions after password reset,
   account disablement, or credential/security changes; clear session on
   invalid identity.
5. **Organization context** — list active memberships, select only an
   organization the user belongs to, and bind the selected user and
   organization to the transaction before any tenant query.
6. **Remediation work items** — tenant-scoped list/read/update operations;
   validate role and object ownership in the database transaction, not only
   in presentation code.
7. **Audit events** — append actor, action, object, tenant, and timestamp
   in the same transaction as the state change where practical. Audit failure
   must not silently turn a failed state change into a reported success.

The adapter should expose domain operations, not raw connections or generic
SQL execution to Flask route handlers.

## Session-bound transaction primitive

The staged store now exposes `authenticated_tenant_connection(user_id,
session_epoch, organization_id)`. It starts one transaction, binds the
authenticated user context, locks the user row with `FOR SHARE`, rejects
inactive accounts or stale session epochs, and then verifies active
organization membership before setting the organization context. The user
row lock remains held until the protected operation commits, so a concurrent
account disablement or session-epoch increment cannot race an operation that
has already passed its session check.

This primitive is the required entry point for future browser-session-backed
tenant operations. The older `tenant_connection` remains available for
non-browser service and scheduler workflows; it must not be used as a
substitute for session validation in Flask request handlers. The Flask runtime
has not yet been migrated to this primitive and remains SQLite-backed.

## Transaction and tenant-isolation rules

- Use the restricted non-owner application database role at runtime; reserve
  the migration/owner role for schema migration jobs only.
- Start a transaction for each protected operation. Set verified
  `app.current_user_id` and `app.current_org_id` with
  transaction-local settings before tenant data access.
- Derive organization IDs from active membership records. Never trust an
  organization ID supplied by a form, URL, cookie, or request header without
  re-checking membership and role in the same transaction.
- Preserve forced row-level security. Do not use a table owner, superuser, or
  `BYPASSRLS` role for normal web requests.
- Apply authorization predicates in the persistence operation as defense in
  depth; a route-level role decorator alone is insufficient.
- Keep audit records tenant-aware and prevent users from reading or changing
  another tenant's work items by guessing identifiers.
- Avoid dual writes across SQLite and PostgreSQL. If an operation cannot be
  made atomic, use an explicit outbox/reconciliation design and test recovery.

## Route migration and regression gates

Before enabling the PostgreSQL backend, add integration tests against the
restricted application role for all of the following:

- Login success/failure, lockout thresholds, lockout expiry, and clearing.
- MFA-required login, invalid TOTP, valid TOTP, recovery-code single-use, and
  MFA enrollment/disable authorization.
- Password-reset token hashing, expiry, replay rejection, and session-epoch
  invalidation across multiple existing sessions.
- Disabled-user rejection and epoch validation on every protected request.
- Organization selection for valid membership, rejection for non-members,
  inactive memberships, and inactive organizations.
- Viewer/analyst/admin permission boundaries for every work-item operation.
- Cross-tenant read, update, and identifier-guessing attempts returning no
  data and causing no mutation.
- Audit event creation, tenant association, and consistency with successful
  and rejected state transitions.
- CSRF, security headers, cookie settings, and logout behavior on the new
  adapter-backed routes.
- Database outage behavior: fail closed, return safe errors, and never fall
  back to SQLite for a PostgreSQL-configured request.

Run the complete existing SQLite suite as a regression baseline as well as
PostgreSQL integration tests. Add migration compatibility tests against a
copy of a representative SQLite dataset before planning any data import.

## Durable integration outbox

Migration `0006_integration_outbox.sql` adds a tenant-RLS-protected PostgreSQL
outbox for Jira and ServiceNow work. The outbox provides tenant-scoped,
idempotent enqueue, `FOR UPDATE SKIP LOCKED` worker claims, per-row lease
tokens, bounded lease durations, explicit delivered state, retry scheduling,
and a dead-letter terminal state. A worker must reconcile provider-side
ambiguous outcomes before enqueueing a new operation; the outbox cannot make
a non-idempotent third-party API exactly-once by itself.

Use `enqueue_in_transaction(db, ...)` inside the already-authorized tenant
transaction when the domain change and delivery event must commit atomically.
The convenience `enqueue(...)` function opens its own tenant transaction and
is intended for independent enqueue operations. The current CLI ticket integration is still
SQLite-backed and is not automatically routed through this outbox. Production
adoption requires a PostgreSQL-backed integration worker, provider-side
idempotency/reconciliation, and a restricted application-role test.

## Rollout and rollback gates

1. Implement the adapter behind the existing fail-closed backend guard.
2. Complete route-level tests and verify RLS using the restricted application
   role, including negative cross-tenant tests.
3. Build and rehearse an idempotent SQLite-to-PostgreSQL migration on a
   disposable staging copy. Reconcile row counts, foreign keys, tenant
   ownership, audit history, and checksums.
4. Rehearse backup restoration and rollback to the last known-good SQLite
   snapshot. Define an explicit write-freeze/cutover window and recovery
   owner.
5. Enable PostgreSQL only in staging, run smoke tests and observe metrics,
   then obtain explicit deployment approval before production cutover.
6. Remove or replace the fail-closed guard only in the same reviewed change
   that switches every Flask persistence operation to the adapter.

A failed health check, missing tenant context, unexpected RLS denial, audit
write failure, migration mismatch, or untested rollback is a stop condition.
There must be no automatic fallback to SQLite after PostgreSQL is selected.

## Current operational decision

Until every gate is satisfied, keep `AST_WEB_BACKEND=sqlite` and
`AST_PLATFORM_DB` pointed at the existing SQLite file. PostgreSQL remains
available for the already-staged tenant services and scheduler only. No
production database, credentials, or deployment settings are changed by this
contract.
