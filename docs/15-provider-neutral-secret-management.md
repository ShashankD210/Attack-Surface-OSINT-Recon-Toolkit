# Provider-neutral runtime secret management

## Decision and scope

The deployment secret-management provider has not yet been selected. Keep the
application integration provider-neutral until the hosting platform, identity
boundary, and operational owner are known. Do not add AWS, Azure, or Google
Cloud SDK dependencies, provider-specific IAM policies, access keys, or
credentials to this repository as a guess.

The supported runtime contract is a directory of read-only credential files.
The application resolves a named secret from its environment first and then
from the file named after that variable under `AST_CREDENTIALS_DIR`.
Production secrets should be delivered as files by the platform secret manager
or workload identity agent. Environment variables should contain only
non-secret settings; a secret environment variable overrides the mounted file
and must therefore not be set accidentally in a production unit's
`EnvironmentFile`.

## Service credential inventory

The systemd units declare these credential names. Provision each service with
only its own set:

| Service | Credential files |
| --- | --- |
| PostgreSQL web | `AST_DATABASE_URL`, `AST_WEB_SECRET_KEY`, `AST_MFA_FERNET_KEY`, `AST_SMTP_HOST`, `AST_SMTP_FROM`, `AST_SMTP_USERNAME`, `AST_SMTP_PASSWORD`, `AST_PUBLIC_BASE_URL` |
| PostgreSQL outbox | `AST_DATABASE_URL`, `AST_WORKER_TOKEN`, `AST_JIRA_BASE_URL`, `AST_JIRA_EMAIL`, `AST_JIRA_API_TOKEN`, `AST_JIRA_PROJECT_KEY`, `AST_SERVICENOW_BASE_URL`, `AST_SERVICENOW_USERNAME`, `AST_SERVICENOW_PASSWORD` |
| Tenant scheduler | `AST_DATABASE_URL`, `AST_SCHEDULER_TOKEN` |

Do not share worker and scheduler tokens. Each token is tenant-bound and
revocable independently. The database URL should use the restricted runtime
role, never the migration role. Keep migration credentials out of the web,
worker, and scheduler units.

## File and process controls

- Store source credential files outside the application checkout, for example
  under `/etc/ast/secrets`; do not place them in `/opt/attack-surface-toolkit`.
- Make the source directory accessible only to the provisioning identity and
  the service's approved read path. Use mode `0700` for the directory and
  `0600` for each source file; avoid group/world-readable or writable files.
- Keep separate files per secret name. Do not put a bundle of multiple secrets
  into one file, print secret contents, or pass secrets on command lines.
- The systemd units use `LoadCredential=` to stage files into the unit's
  private runtime credential directory and set `AST_CREDENTIALS_DIR` there.
  The pre-start validator checks that expected files exist, are regular
  non-symlink files, have no group/world permissions, are bounded in size,
  and contain no NUL bytes. It prints names and diagnostics only, never values.
- The preflight is a hygiene check, not a cloud IAM authorization test or
  proof that a secret is valid. It does not connect to PostgreSQL, SMTP, Jira,
  or ServiceNow.
- Do not place secret values in `web.env`, `worker.env`, or
  `scheduler.env`. Those files are for non-secret settings such as
  `AST_WEB_BACKEND`, `AST_COOKIE_SECURE`, and the default-off provider
  write gate.

## Provisioning and rotation procedure

1. Choose the hosting provider and its supported workload identity mechanism.
   Prefer short-lived workload identity or an agent that materializes files;
   avoid long-lived cloud access keys on the host.
2. Create separate identities/policies for web, outbox, scheduler, and the
   backup operator. Grant read access only to each service's required secret
   names. The web process must not be able to read provider-write tokens, and
   the scheduler must not be able to read ticket-provider credentials.
3. Provision files into the configured source directory with restrictive
   ownership and permissions. Never commit real values or add them to CI
   variables unless a specific isolated integration test requires them.
4. Run `systemd-analyze verify` against the service units, then restart one
   service at a time. Inspect `systemctl status` and sanitized journal output;
   never enable shell tracing or dump the credential directory.
5. Rotate a secret by updating the provider version, rematerializing the
   corresponding file atomically, running the preflight, and restarting only
   the affected unit. For database or service-principal token rotation, verify
   the new credential first and retain a short controlled overlap only if the
   provider supports it. Revoke the old token after successful health and
   tenant-scope checks.
6. Test revocation and restart behavior in staging. A file being present does
   not prove the credential is current, authorized, or correctly tenant-bound.

## Provider selection checklist

Before implementing provider-specific integration, record:

- Hosting platform and region.
- Secret manager product and workload identity mechanism available to the
  deployed compute (VM, container, Kubernetes, or managed service).
- Whether systemd is the process supervisor or another runtime needs a
  file-materialization adapter.
- Secret versioning, atomic rotation, audit logging, access review, recovery,
  and outage behavior.
- Separate least-privilege access policy for each runtime identity.
- Key-management and backup/restore approach for the MFA Fernet key and age
  backup identity.

Once the provider is selected, implement a provider-specific provisioning
adapter that writes the existing file contract. Keep provider SDKs and IAM
permissions in deployment automation, not in application request paths. Do
not change the application contract or add cloud credentials to the repository
merely to support a provider.

## Validation boundary

CI can test the preflight's filesystem checks and service configuration
syntax. It cannot validate the actual cloud workload identity, provider IAM,
secret version permissions, staging revocation, or service availability.
Those checks require a staging deployment and sanitized evidence. Keep
external ticket writes disabled until provider reconciliation tests have
passed.
