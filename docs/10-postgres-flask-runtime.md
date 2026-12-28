# PostgreSQL Flask runtime adapter

The Flask application now dispatches to scripts/postgres_web_platform.py when
AST_WEB_BACKEND=postgres. This adapter does not call the SQLite platform
repository or scan-history database. Authentication, password-reset tokens,
login throttling, MFA recovery codes, organization selection, dashboard work
items, scan history, inventory snapshots, and work-item updates use PostgreSQL.

## Deployment sequence

1. Provision the schema with a dedicated migration owner, not the web role:

   `AST_DATABASE_URL="$AST_DATABASE_MIGRATOR_URL" python -m scripts.postgres_store migrate`

2. Configure the web process with AST_WEB_BACKEND=postgres and AST_DATABASE_URL
   pointing to a restricted application role. That role must not own tenant
   tables and must not have BYPASSRLS. Keep AST_DATABASE_MIGRATOR_URL out of
   the web process unless the optional auto-migration switch is deliberately
   enabled for a controlled environment.

3. Configure AST_WEB_SECRET_KEY, AST_MFA_FERNET_KEY, AST_COOKIE_SECURE=1,
   AST_SMTP_HOST, AST_SMTP_FROM, AST_PUBLIC_BASE_URL, and the SMTP STARTTLS
   credentials as deployment secrets. Admin accounts require enrolled MFA.
   Password-reset email is sent only through the existing HTTPS/STARTTLS SMTP
   delivery helper.

4. Create users and active organization memberships using the approved
   administration/migration workflow. A user with one membership is assigned
   that workspace after login; users with multiple memberships must select a
   workspace. The selected organization is never trusted by itself: each
   protected data operation revalidates the user session epoch and membership
   in the same PostgreSQL transaction as the tenant query.

## Scope and known rollout boundary

The dashboard reads tenant-scoped PostgreSQL scans, work items, and verified
inventory snapshots. Work-item updates use the tenant service API. The old
SQLite runtime remains available when AST_WEB_BACKEND=sqlite; selecting the
PostgreSQL backend no longer silently initializes or reads SQLite.

The scanner execution pipeline and its scheduler/worker identity still need a
separate cutover so scan creation and completion are always performed through
the PostgreSQL scan lifecycle. The PostgreSQL ticket worker still needs concrete
Jira/ServiceNow provider handlers, provider-side reconciliation, deployment
supervision, and secret-manager integration. SMTP/provider credentials and
staging access are deployment inputs and are not included in source control.

Do not close the PostgreSQL migration or tenant-isolation issues until the
scanner/background paths, all report/export/download routes, user-management
operations, provider integrations, and staging backup/restore/rollback checks
have passed in a production-like environment.
