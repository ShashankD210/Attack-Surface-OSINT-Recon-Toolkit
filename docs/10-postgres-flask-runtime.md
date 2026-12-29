# PostgreSQL Flask runtime and tenant cutover

The Flask application can select the PostgreSQL adapter with
`AST_WEB_BACKEND=postgres`. In this mode it does not initialize or read the
legacy SQLite platform or scan-history stores. Keep the SQLite backend as a
separate, explicit local-development/rollback option; do not mix persistence
backends within one request.

## Implemented repository-side runtime paths

The PostgreSQL Flask adapter currently includes:

- PostgreSQL authentication, session-epoch invalidation, persistent login and
  password-reset throttling, single-use hashed reset tokens, SMTP STARTTLS
  delivery, TOTP MFA and one-time recovery codes.
- Verified workspace selection and membership/session revalidation before
  protected tenant operations.
- Tenant-scoped dashboard work items, scan history, inventory snapshots and
  work-item updates.
- Tenant-scoped inventory PDF, JSON and CSV exports plus scan CSV export.
  Export routes read the verified PostgreSQL tenant snapshot and return
  no-store attachment responses.
- Organization-admin-only user listing, creation and update operations,
  including audit/session invalidation behavior.
- PostgreSQL scan lifecycle primitives and a non-human worker API that derives
  the user and organization from an active service-principal token. The
  worker does not accept caller-supplied tenant IDs and checks target grants,
  membership, session epoch and scan ownership.
- An opt-in tenant-aware passive scheduler. It is disabled unless explicitly
  enabled, uses a tenant-bound service principal, records scan state and
  inventory snapshots in PostgreSQL, and marks failed runs.
- A PostgreSQL outbox daemon with lease-fenced delivery, concrete Jira and
  ServiceNow create/reconcile handlers, correlation markers and bounded
  explicit-429 retries. Ambiguous POST outcomes are reconciled or retained for
  operator review rather than blindly replayed. External ticket writes remain
  disabled unless `AST_ENABLE_TICKET_WRITES=1` is explicitly set.

The repository has unit and PostgreSQL integration coverage for these paths,
including tenant-bound scan worker behavior, provider correlation/reconcile,
outbox lease handling, web tenant context, export route guards, MFA, and
administrator operations. CI runs the test suite and PostgreSQL service-backed
integration tests. Passing CI is repository evidence, not proof of staging
deployment or live third-party connectivity.

## Deployment sequence

1. Apply versioned migrations with a dedicated migration-owner DSN:

   `AST_DATABASE_URL="$AST_DATABASE_MIGRATOR_URL" python -m scripts.postgres_store migrate`

2. Run the web process with `AST_WEB_BACKEND=postgres` and
   `AST_DATABASE_URL` pointing to a restricted application role. The web role
   must not own tenant tables and must not have `BYPASSRLS`. Do not expose the
   migration-owner DSN to the web process.
3. Configure `AST_WEB_SECRET_KEY`, `AST_MFA_FERNET_KEY`,
   `AST_COOKIE_SECURE=1`, `AST_SMTP_HOST`, `AST_SMTP_FROM`,
   `AST_PUBLIC_BASE_URL`, and SMTP STARTTLS credentials in the deployment
   secret manager. Never commit these values. Enroll administrator MFA through
   the documented operator CLI and validate recovery procedures.
4. Create organizations, memberships, users and service principals through
   approved administrative workflows. Store service tokens only in the
   deployment secret manager; revoke and rotate them through the operator
   workflow.
5. For scheduled scans, explicitly enable the tenant scheduler only after
   reviewing the TOML target allowlist, tenant service principal, output
   isolation and passive-only execution policy.
6. For Jira/ServiceNow, configure provider credentials with least-privilege
   scopes and validate sandbox create/reconcile behavior before setting
   `AST_ENABLE_TICKET_WRITES=1`. Keep it unset/false until an operator approves
   the live integration.
7. Validate every protected route and background worker against two test
   tenants, including denial of cross-tenant reads, writes, exports, scan
   completion and outbox acknowledgement. Exercise account recovery and
   session invalidation.

## Remaining acceptance gates

The following are deployment/staging tasks, not missing source-code toggles:

- Production-like SQLite snapshot migration using representative approved
  data, followed by checksums/row counts and an isolated PostgreSQL restore.
- Staging two-tenant end-to-end authorization tests covering scanner execution,
  scheduler, exports/downloads, user administration and integration workers.
- Live SMTP delivery/recovery, Jira and ServiceNow sandbox validation,
  secret-manager permissions, supervised worker/scheduler deployment and
  incident/rollback rehearsal.
- Provider backup/restore, key escrow recovery, legal-hold reconciliation,
  and measured RPO/RTO evidence.

Do not close issues #3, #4, #5 or #6 solely because unit tests or CI pass.
Close each only when its own acceptance criteria are evidenced in the approved
staging/operations system. Do not attach credentials, private keys, customer
data, Terraform state or confidential case details to GitHub issues.
