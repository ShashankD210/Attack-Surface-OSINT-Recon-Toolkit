# Staging acceptance runbook: PostgreSQL, identity, integrations and recovery

This runbook is an execution record template and a set of gates. It does not
claim that staging SMTP, provider APIs, load tests, backup restoration or
rollback have been executed. Run it only in an isolated staging environment
with synthetic data and test-only credentials.

## 1. Preconditions and safety

- Use a dedicated staging PostgreSQL instance and the restricted application
  role. Keep schema migration credentials separate from runtime credentials.
- Use a dedicated SMTP test mailbox and Jira/ServiceNow sandbox projects.
- Confirm that the public base URL is HTTPS and that remote web binds use
  `AST_COOKIE_SECURE=1`.
- Do not copy production secrets or production personal data into staging.
- Record application commit, migration versions, configuration revision,
  database identifier, test operator and UTC start time.
- Keep `AST_WEB_BACKEND=sqlite` until the Flask adapter contract is fully
  implemented and every gate in `docs/10-postgres-flask-adapter-contract.md`
  passes. Do not try to bypass the fail-closed guard in staging.

## 2. SMTP and MFA acceptance

1. Configure `AST_SMTP_HOST`, `AST_SMTP_PORT`, `AST_SMTP_USERNAME`,
   `AST_SMTP_PASSWORD`, `AST_SMTP_FROM`, `AST_SMTP_STARTTLS=1`, and an
   `AST_PUBLIC_BASE_URL` beginning with `https://` using the staging
   secret manager.
2. Create a synthetic staging user with a mailbox controlled by the test team.
3. Request a password reset and verify the message arrives, the link uses the
   staging HTTPS host, expires after its configured lifetime, and is single-use.
4. Verify that an unknown username receives the same public response and that
   SMTP credentials and reset tokens never appear in logs.
5. Enroll TOTP for a synthetic user; verify valid and invalid codes, recovery
   code single-use, and session invalidation after password/security changes.
6. Record SMTP provider message ID (not message contents or credentials),
   delivery latency, MFA test results and sanitized log evidence.

A successful local mock test is not evidence of live SMTP delivery. Do not
mark this section complete without a real staging mailbox test.

## 3. PostgreSQL backup and restore rehearsal

Run from a controlled staging operator host. Supply connection strings through
a secret manager or protected environment; never commit them.

```sh
umask 077
pg_dump --format=custom --no-owner --no-acl "$AST_STAGING_DATABASE_URL" \
  --file "staging-before-cutover.dump"
sha256sum staging-before-cutover.dump > staging-before-cutover.dump.sha256
pg_restore --list staging-before-cutover.dump > staging-before-cutover.contents.txt
```

Create a fresh, disposable restore database, then restore and verify:

```sh
createdb "$AST_RESTORE_DATABASE_NAME"
pg_restore --no-owner --no-acl --dbname="$AST_RESTORE_DATABASE_URL" \
  staging-before-cutover.dump
psql "$AST_RESTORE_DATABASE_URL" -v ON_ERROR_STOP=1 \
  -c "SELECT version FROM schema_migrations ORDER BY version"
```

Compare tenant-scoped row counts for users, organizations, memberships,
work items, scans, audit events, inventory snapshots and outbox records against
a sanitized pre-backup manifest. Run the restricted-role RLS tests against the
restored database. Verify application startup, health checks and representative
read operations. A successful `pg_restore` alone is not a successful rehearsal.

## 4. Rollback rehearsal

- Freeze writes before recording the final export/migration watermark.
- Restore the backup into a second disposable database and validate checksums,
  migration versions, row counts, foreign keys and tenant boundaries.
- Simulate a failed health check and prove that the candidate PostgreSQL
  runtime is not exposed to users.
- If any post-cutover writes exist, reconcile them before considering rollback;
  switching a database URL alone loses data.
- Record measured recovery time, data-loss window, manual actions and owner
  approval. Do not perform production rollback from this runbook.

## 5. Load and security acceptance

Use only synthetic data and a staging deployment. Ramp traffic gradually and
record p50/p95/p99 latency, throughput, error rate, DB pool saturation, lock
waits, CPU, memory and queue age. Include login, authenticated dashboard reads,
tenant-scoped work-item reads/updates, outbox enqueue/claim and health checks.
Stop on unexpected cross-tenant data, elevated 5xx rates, queue duplication,
unbounded retries or resource exhaustion.

Run the repository suites first:

```sh
make test
python -m unittest discover -s tests -p 'test_postgres_*.py' -v
python -m unittest discover -s tests -p 'test_web_session_security.py' -v
```

Before using a broader approved load generator, run the repository's bounded
read-only HTTP probe against the isolated staging Flask URL:

```sh
python scripts/staging_acceptance_probe.py https://staging.example.test \\
  --confirm-staging --requests 40 --concurrency 4 --timeout 5
```

The probe sends GET requests only to `/healthz`, `/login`, `/dashboard`, and
`/metrics`; it caps the request count and concurrency, requires HTTPS for
non-loopback hosts, checks baseline security headers, and verifies that the
unauthenticated dashboard/metrics routes do not return a successful response.
It is a smoke/load gate, not a substitute for authenticated tenant-isolation
or realistic capacity tests. Keep the JSON report with the staging evidence.

Then run the external load generator approved by the staging owner, with a
documented request mix and explicit rate/concurrency limits. Do not use
production endpoints or real customer targets. Verify that cross-tenant
identifier guessing, inactive memberships, stale session epochs, viewer writes,
CSRF failures and database outages fail closed.

## 6. Sign-off record

Record PASS/FAIL/NOT RUN for each section, sanitized evidence locations,
commit SHA, migration checksums, measured performance, unresolved findings,
and approvals from the database, application, security and deployment owners.
Production cutover remains blocked while any required item is NOT RUN or FAIL.
