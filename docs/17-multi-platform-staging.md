# Multi-platform staging deployment blueprints

This guide provides a common, safe staging baseline for AWS, Azure, Google Cloud
and conventional VPS deployments. It deliberately separates application
configuration from cloud-provider identity and networking. The repository does
not know the current account, region, DNS zone, network topology, database
service, or deployment mechanism, so these are implementation blueprints and
acceptance gates—not claims that cloud resources have been provisioned.

## Common application baseline

Use the existing production container image and PostgreSQL runtime. Keep the
web process, background workers, scheduler and outbox worker as separate
services with least-privilege identities. Run migrations as a one-shot release
job using the migration role; never migrate automatically from the web process.
Use PostgreSQL with forced tenant RLS, private networking, TLS, and distinct
application/migration/service-principal credentials.

Required configuration (inject from the platform secret manager; never commit
values):

- `AST_WEB_BACKEND=postgres`
- `AST_DATABASE_URL` — restricted application-role DSN
- `AST_DATABASE_MIGRATOR_URL` — migration-role DSN, only for release job
- `AST_WEB_SECRET_KEY` — high-entropy secret
- `AST_COOKIE_SECURE=1`
- `AST_PUBLIC_BASE_URL` — HTTPS public staging URL
- `AST_CREDENTIALS_DIR` — mounted provider credentials directory, only when
  integration preflight is being performed

Do not enable ticket writes, active scanning, destructive retention, or
production data migration in a default staging deployment. Use synthetic
tenant data and separate non-production provider projects. Restrict ingress
to the required HTTPS listener and approved operator/network ranges. Keep
PostgreSQL, secret stores, worker queues and management ports private.

## AWS blueprint

Recommended starting shape: ECS Fargate service (web) behind an Application
Load Balancer, private RDS PostgreSQL, ECR image repository, Secrets Manager,
CloudWatch logs/alarms, and separate ECS tasks for migrations and background
workers. EKS or EC2 may be used where already standardized, but do not add
Kubernetes solely for this application.

- Use task roles and short-lived AWS credentials; do not place static access
  keys in GitHub secrets or container environment files.
- Scope the web task role to read only its runtime secrets. Give the migration
  task a separate role/secret. Restrict RDS security groups to application and
  migration task security groups.
- Require TLS at the load balancer, health checks, access logs, and alarms for
  5xx rate, latency, task restarts and database saturation.
- Encrypt RDS and backup storage with customer-managed KMS keys where required.
  Separate backup read/write permissions from restore permissions and document
  key recovery.

## Azure blueprint

Recommended starting shape: Azure Container Apps (web and worker apps) or
App Service for the web tier, Azure Database for PostgreSQL Flexible Server,
Azure Container Registry, Key Vault, private networking, and Azure Monitor.
Use a one-shot Container Apps Job or controlled release job for migrations.

- Prefer managed identities for Key Vault and registry access; avoid long-lived
  service-principal secrets.
- Use separate managed identities for runtime and migration tasks. Restrict
  PostgreSQL firewall/private endpoint access to the application subnet.
- Terminate HTTPS at the managed ingress or approved gateway; enable diagnostic
  settings and alerts for HTTP failures, restarts and database health.
- Use Key Vault-backed encryption/backup key controls and document recovery
  permissions separately from normal runtime access.

## Google Cloud blueprint

Recommended starting shape: Cloud Run service (web) and separate Cloud Run
Jobs/services (migrations/workers), Cloud SQL for PostgreSQL with private IP,
Artifact Registry, Secret Manager, Cloud Logging/Monitoring, and a load
balancer or managed HTTPS ingress as required.

- Use dedicated service accounts and Workload Identity Federation; do not use
  downloadable service-account keys.
- Grant runtime service account access only to runtime secrets and Cloud SQL
  connectivity. Use a distinct migration service account and database role.
- Keep Cloud SQL on private IP and limit connectivity to the application
  network. Configure HTTPS, request/instance limits, health checks and alerts.
- Enable approved backup/PITR settings and define who can decrypt and restore
  backup artifacts independently of routine runtime access.

## VPS blueprint

Recommended starting shape: Docker Compose or the existing systemd units,
Caddy/Nginx as the TLS reverse proxy, PostgreSQL on a private interface or a
separate managed host, and systemd-managed workers/timers.

- Use a dedicated unprivileged service account, restrictive file permissions,
  SSH keys with MFA, host firewall, unattended security updates and monitored
  disk capacity.
- Keep PostgreSQL bound to localhost/private networking; firewall it from the
  public internet. Use separate OS/service identities for web, workers and
  migrations.
- Store secrets in root-owned files or systemd credentials with restrictive
  permissions; do not put secrets in shell history, Compose files or Git.
- Enable TLS, access/error logs, log rotation, host monitoring and tested
  off-host encrypted backups. Restrict SSH to approved admin networks.

## GitHub Actions environment protection

The workflow `.github/workflows/staging-platform-acceptance.yml` supports
`aws`, `azure`, `gcp` and `vps`. It runs only when manually dispatched,
requires explicit staging confirmation and an HTTPS URL, and performs the
existing bounded GET-only acceptance probe. It does not deploy infrastructure,
authenticate to cloud accounts, mutate application data, or use cloud
credentials.

Before dispatching, create four GitHub Environments named
`staging-aws`, `staging-azure`, `staging-gcp` and `staging-vps`.
Configure required reviewers, restrict deployment branches to the intended
protected branch, and keep environment secrets empty unless a separately
reviewed future workflow needs them. The environment is a release gate, not
proof that the selected provider's cloud resources are configured.

## Provider-specific acceptance checklist

For each platform, independently verify:

1. HTTPS certificate, DNS, ingress restrictions and application health.
2. PostgreSQL private reachability, TLS, restricted application role and
   migration role separation.
3. Two synthetic tenants: cross-tenant read, update, export and retention
   denial using the deployed database policies and actual service identities.
4. Worker restart, cancellation, lease expiry, duplicate delivery prevention
   and queue recovery under representative load.
5. Secret rotation and workload identity permissions; confirm no static
   credentials appear in logs, process arguments or image layers.
6. Encrypted backup, remote checksum verification, key recovery and a restore
   into an isolated database. Record observed RPO/RTO rather than inferring
   them from CI.
7. Observability for API errors, worker lag, database saturation, backup age,
   failed restores and security-relevant audit events.
8. Legal-hold synchronization between the authoritative register, PostgreSQL
   retention policy and filesystem artifact markers.

Run the common smoke probe after deploying the application:

```sh
python -m scripts.staging_acceptance_probe "$AST_STAGING_BASE_URL" \
  --confirm-staging --requests 40 --concurrency 4 --timeout 5
```

Then run the platform-specific tenant, worker, provider, backup and recovery
tests described in `docs/16-tenant-retention-and-acceptance.md`. A passing
HTTP smoke probe does not satisfy those deeper acceptance gates.

## Rollout and rollback

Deploy to a new isolated staging service/revision first. Apply schema
migrations as a separately approved step after a verified backup. Route only
staging traffic to the new revision, run the acceptance checklist, and retain
the previous image/revision. On failure, stop traffic to the new revision and
roll back the application revision. Do not reverse or manually edit applied
database migrations; use a forward corrective migration or restore the
pre-change backup into a separately validated database.

## Inputs required before provisioning

Actual infrastructure changes require the platform owner to supply the
provider account/project/subscription, region, desired service topology,
domain/DNS ownership, network boundaries, PostgreSQL target, backup
destination and secure secret-management integration. Do not paste secrets
into issues or pull requests. Without those inputs, this repository change
provides safe deployment patterns and a platform-selectable acceptance gate,
not live cloud provisioning.
