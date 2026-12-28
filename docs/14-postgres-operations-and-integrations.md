# PostgreSQL operations, integrations and deployment

## Implemented runtime components

- PostgreSQL outbox handlers create Jira Cloud issues and ServiceNow incidents.
- Each event uses a stable correlation marker. Ambiguous POST outcomes are reconciled with provider GET requests; multiple matches are treated as errors.
- HTTP 429 responses receive bounded retries. Network failures and server errors from POST are ambiguous and are never blindly replayed.
- Credentials are resolved from environment variables or files in AST_CREDENTIALS_DIR, supporting secret-manager-mounted files and systemd credentials.
- scripts.postgres_outbox_daemon continuously polls one tenant and is intended to run under a process supervisor.
- deploy/systemd/ast-postgres-outbox.service supplies restart-on-failure and process hardening.

## Worker deployment

Create a least-privilege PostgreSQL user with active membership in exactly the organization whose outbox it may process. Configure AST_WORKER_USER_ID, AST_WORKER_ORGANIZATION_ID and AST_DATABASE_URL in root-readable /etc/ast/worker.env. Install the systemd unit and run:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now ast-postgres-outbox
sudo systemctl status ast-postgres-outbox
journalctl -u ast-postgres-outbox -f
```

The current worker authenticates using an active PostgreSQL user/session epoch and analyst/admin membership. It is not yet a distinct non-human service-principal model; do not use a human administrator for unattended production operation.

## Provider credential names

Jira: AST_JIRA_BASE_URL, AST_JIRA_EMAIL, AST_JIRA_API_TOKEN, AST_JIRA_PROJECT_KEY.

ServiceNow: AST_SERVICENOW_BASE_URL, AST_SERVICENOW_USERNAME, AST_SERVICENOW_PASSWORD.

Provider payloads must include asset_type, asset_value, target, risk_score and assessment. Use a deterministic dedupe_key per provider/work item. Materialize secrets as read-only files named after these variables and set AST_CREDENTIALS_DIR to the containing directory. Environment variables remain supported for development. Never commit credentials.

## Remaining acceptance work

- Replace the current tenant user identity with a dedicated service-principal schema and service authentication.
- Finish PostgreSQL report/export/download endpoints and all user-administration Flask routes before declaring Flask migration complete. Do not expose SQLite-backed paths in PostgreSQL mode.
- Migrate scheduler scan lifecycle to a dedicated service identity and pass a live session epoch to every PostgreSQL service call.
- Bind a concrete cloud secret-manager provider and IAM/workload identity in the target environment. The file-mount contract is implemented; cloud account credentials are not embedded.
- Validate SMTP, Jira and ServiceNow credentials in isolated staging, including create/reconcile behavior, cross-tenant denial, worker restart and credential rotation.
- Rehearse encrypted backup/restore, migration and rollback in staging. Capture RPO/RTO, backup age, restore duration and validation output. Never reverse applied migrations as an emergency shortcut.
