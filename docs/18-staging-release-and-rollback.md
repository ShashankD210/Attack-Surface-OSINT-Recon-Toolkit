# Staging release and rollback controls

This runbook defines the provider-neutral release contract for AWS, Azure,
Google Cloud and VPS staging deployments. It complements
[the provider blueprints](17-multi-platform-staging.md). It does not provision
resources or authorize production changes.

## Release invariants

- Deploy an immutable image digest, not a mutable tag such as `latest`.
- Use a dedicated staging account/project/subscription and synthetic tenant
  data. Never copy production data into staging without an approved,
  separately reviewed sanitization and transfer process.
- Keep web, worker, scheduler, outbox and migration identities separate.
  Runtime identities must not own tables, bypass RLS, or have schema-change
  privileges.
- Keep PostgreSQL and management endpoints private. Expose only the required
  HTTPS ingress.
- Inject secrets at runtime from the platform secret manager. Do not place
  credentials in Git, image layers, workflow outputs, command-line arguments
  or deployment artifacts.
- Keep migrations as an explicit one-shot release stage. Never run migrations
  automatically when the web service starts.
- Keep destructive retention, active scanning and external ticket writes
  disabled until separately approved and tested in staging.

## Required release inputs

Record these values in the change ticket or release record; do not commit
secret values:

| Input | Requirement |
| --- | --- |
| Environment | Explicit non-production environment name |
| Image | Registry plus immutable image digest |
| Source | Git commit SHA and approved change/PR |
| Database | Staging endpoint identity and migration target name |
| Backup | Verified pre-migration backup identifier and checksum |
| Secrets | Secret-manager references and rotation owner |
| Rollback | Previous known-good image digest and operator |
| Approval | Application, database and infrastructure approvers |

Reject a release if any value is missing or if the target cannot be proven to
be staging.

## Deployment sequence

1. Confirm the protected provider-specific GitHub Environment is configured
   with required reviewers and deployment branch restrictions.
2. Verify the image digest, source SHA, dependency/security checks and
   repository CI status.
3. Confirm the staging database is isolated, tenant RLS is enabled and forced
   where required, and the application role is not a table owner or
   `BYPASSRLS` role.
4. Verify a recent encrypted backup, its checksum, archive integrity, and
   restore-key availability. A backup job succeeding is not a restore test.
5. Deploy the immutable image to a non-serving revision or isolated staging
   service. Keep the previous healthy revision available.
6. Run the one-shot migration job with the migration identity only. Record
   migration version and result. Stop on any migration error.
7. Route staging traffic to the new revision and run the bounded GET-only
   smoke probe from the multi-platform workflow.
8. Run the deeper acceptance suite: two-tenant authorization, worker
   cancellation/restart/lease expiry, outbox idempotency, integration
   preflight, backup restore, monitoring and legal-hold synchronization.
9. Record evidence, observed latency/error rates, worker lag, backup age and
   restore results. Do not infer RPO/RTO from CI.
10. Keep the release in staging until the environment owner approves the
    results. Production promotion is a separate change and approval.

## Rollback decision and procedure

Rollback the application revision when health checks fail, authorization
boundaries regress, workers repeatedly restart, queue lag grows without
recovery, or error/latency thresholds exceed the release's approved limits.

1. Stop promotion and prevent new traffic reaching the candidate revision.
2. Preserve logs, audit events, deployment metadata and failed-job evidence.
3. Route traffic back to the previous known-good immutable image/revision.
4. Confirm web health, worker health, tenant isolation and queue processing.
5. Check database compatibility before restarting old application code.
6. Never reverse or manually edit an applied migration. If the old application
   is incompatible with the new schema, use a reviewed forward-fix migration
   or restore the verified pre-change backup into a separate isolated
   database and validate it before switching.
7. Re-run the acceptance probe and record the rollback outcome and follow-up
   owner.

## Provider execution mapping

| Platform | Revision/rollback mechanism | Identity and secret boundary |
| --- | --- | --- |
| AWS | ECS task-definition/service deployment; retain previous task definition | Separate ECS task roles; Secrets Manager |
| Azure | Container Apps revision or App Service deployment slot | Separate managed identities; Key Vault |
| GCP | Cloud Run revision and traffic split | Separate service accounts; Secret Manager |
| VPS | Versioned Compose image digest or systemd release directory; retain previous release | Dedicated OS users; root-owned files/systemd credentials |

Use the platform's native health-gated rollout and rollback mechanism. Do not
implement a generic script that silently changes cloud resources: provider
credentials, topology, state backends and failure semantics must be reviewed
for the selected target first.

## Infrastructure-as-code requirements

Before adding executable Terraform/Pulumi/Ansible resources, the platform
owner must select the provider and supply non-secret design inputs: account
or project boundary, region, VPC/CIDR ownership, ingress source ranges,
subnet layout, DNS/TLS ownership, database engine/version/size, backup
retention, encryption-key ownership, workload identity model and state
backend. Credentials must be delivered through an approved secure connection,
never in chat or repository files.

Every IaC change must include:
- pinned provider/tool versions and a committed lock file;
- remote state with encryption, access control and locking;
- plan-only CI on pull requests, with no apply credentials;
- explicit environment approval for apply and destroy;
- private database networking, encrypted storage and deletion protection;
- least-privilege workload identities and secret-manager references;
- cost estimates, tagging, outputs that exclude secrets, and drift review;
- validation/lint/security scanning and a documented teardown/rollback plan.

Do not create a default public database, wildcard ingress, static cloud keys,
or an automatically applied plan. Do not run `terraform apply` or destroy
against an account until the target and approvals are verified.

## Evidence and ownership

The release record should link the commit, image digest, workflow run,
migration result, backup checksum, acceptance results, monitoring snapshot,
approvers and rollback result. Assign an owner and due date to every failed
gate. A passing HTTP smoke probe alone is not a deployment acceptance.
