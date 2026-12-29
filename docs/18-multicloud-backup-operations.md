# Multi-cloud backup operations and readiness

This runbook is the operational companion to the Terraform storage baselines in
`infra/aws-backup`, `infra/azure-backup` and `infra/gcp-backup`. It defines
the controls that must exist before a provider destination is approved for
production backups. It does not provision resources or assert that any account
has passed these gates.

## Non-negotiable security boundaries

- Encrypt every database backup client-side with the repository's age-based
  backup process before upload. Provider-side encryption is defense in depth.
- Use short-lived workload identity or operator SSO. Do not create downloadable
  long-lived cloud keys for CI or application workloads.
- Separate backup-writer, backup-reader and restore-operator permissions.
  Routine application identities must not delete backup objects, versions,
  snapshots or encryption keys.
- Keep storage private. Use private endpoints/private service access where
  supported and enforce organization-level IAM/network policy for object APIs.
- Use a separately protected, encrypted Terraform state backend with locking.
  Restrict state readers because state can contain sensitive infrastructure
  metadata. Never commit state, plans, tfvars or credentials.
- Require a reviewed plan and an independently approved apply. These repository
  workflows intentionally do not run cloud plans or applies.
- Keep encryption-key recovery material in an approved escrow process separate
  from the backup storage account. A backup that cannot be decrypted is not a
  recoverable backup.

## Provider implementation gates

### AWS

- Use an IAM role assumed through OIDC/workload identity; scope trust to the
  exact repository, branch/environment and workflow subject.
- Restrict the writer to required bucket/object operations and multipart
  cleanup. Restrict restore reads to a separate role. Deny delete/version-delete
  to routine runtime identities.
- Keep S3 Block Public Access enabled and require TLS with the bucket policy's
  `aws:SecureTransport` deny condition.
- Use SSE-KMS with an approved customer-managed key when policy requires it;
  scope key use separately for writer and restore roles and test key recovery.
- Add organization-approved VPC endpoint/bucket policy restrictions where
  practical. Confirm those conditions do not block approved restore paths.
- Configure CloudTrail data events or equivalent object-level audit coverage
  where required, plus alarms for denied access and unexpected deletes.

### Azure

- Use federated workload identity or managed identity; do not rely on storage
  account keys or long-lived service-principal secrets.
- Keep shared-key authorization disabled and public network access disabled.
  Provision a private endpoint and private DNS before testing uploads.
- Grant narrowly scoped data-plane roles to writer and restore identities;
  keep role assignment and key-management permissions with a separate admin.
- Confirm blob and container soft-delete/version retention meet policy, and
  verify immutable/WORM retention separately if regulatory policy requires it.
- Enable diagnostic settings for storage read/write/delete and authorization
  failures, and route logs to a separately protected destination.

### Google Cloud

- Use Workload Identity Federation and dedicated service accounts; avoid
  service-account key files.
- Enforce public access prevention and uniform bucket-level access. Grant
  object create/read/list permissions only as needed; keep object delete and
  retention-policy administration separate.
- Use CMEK where required and verify Cloud KMS key access and recovery by the
  restore identity. Confirm key rotation does not make historical objects
  inaccessible.
- Restrict access through organization policy and approved network controls.
  Configure Cloud Audit Logs for data access where required.
- Validate soft-delete and retention behavior against current project policy;
  add bucket retention/lock only after legal and operational review because
  locked retention can be irreversible.

## Backup and recovery acceptance

For each environment, record the following in the approved operations system:

| Measure | Required evidence |
| --- | --- |
| Backup completion | Timestamp, database identity, archive size and job result |
| Integrity | Local checksum and independently verified remote checksum |
| Encryption | age recipient/key identifier (never private key material) and provider encryption status |
| Retention | Effective lifecycle/soft-delete/immutability settings and legal-hold behavior |
| Restore | Isolated target, restore log, schema/migration check and application smoke test |
| RPO | Maximum observed data-loss window from a successful restore exercise |
| RTO | Measured time from restore authorization to validated service readiness |
| Key recovery | Successful retrieval/use of escrowed recovery material by authorized operators |
| Audit | Evidence of access logging and alert delivery |

A successful upload is not a successful backup. A backup is accepted only after
an isolated restore has completed, checksums have been verified, the database
migration ledger is valid, and application-level checks pass.

## Suggested operating cadence

- Every backup: verify process exit status, archive checksum, encryption output
  and upload result; alert on missing or stale backup.
- Daily: check latest successful backup age, storage errors, capacity/cost
  anomalies and access-denied events.
- Monthly: review IAM bindings, workload identity trust conditions, key status,
  lifecycle/retention settings and alert routing.
- Quarterly, and after material platform changes: restore a representative
  backup into an isolated environment, measure RPO/RTO, test key recovery and
  record evidence.
- Before any retention or key-policy change: assess legal holds, restore
  dependencies, immutable retention and rollback limitations.

Tune the exact cadence and thresholds to the formally approved business RPO,
RTO, data classification and regulatory obligations. Do not invent targets in
Terraform defaults.

## Rollout sequence

1. Confirm the account/project/subscription, region, data classification,
   approved storage class, network boundary and retention policy.
2. Establish the encrypted remote state backend and short-lived operator access.
3. Review Terraform plan, provider IAM, encryption, retention, deletion
   protection, network controls and expected costs with a second operator.
4. Provision only after approval; configure private connectivity and identity
   bindings before enabling backup transfer.
5. Perform a test upload using a synthetic database, verify checksums and
   encryption, then restore into an isolated target.
6. Test denied actions using the routine writer/runtime identities, including
   delete attempts and cross-environment access.
7. Enable production scheduling only after the restore, key-recovery, alerting
   and RPO/RTO evidence has been accepted.

## Incident and recovery procedure

If a backup is missing, corrupt, unexpectedly deleted or inaccessible:

1. Pause destructive retention and cleanup jobs for the affected destination.
2. Preserve audit logs, object versions, job output and relevant state snapshots.
3. Revoke compromised writer credentials and rotate affected identity bindings.
4. Select the latest independently verified backup and confirm its checksum.
5. Retrieve decryption material through the approved escrow process; never
   transmit private keys through tickets, chat or CI logs.
6. Restore to an isolated target, validate migration state and application
   behavior, then obtain recovery approval before traffic cutover.
7. Record incident timeline, data-loss window, recovery duration and corrective
   actions. Resume retention only after legal-hold and integrity review.

## Platform readiness record

Do not mark a provider ready until each item has an evidence link and owner:

- [ ] Cloud account/project/subscription and region approved
- [ ] Workload identity trust restricted to approved repository/environment
- [ ] Writer and restore roles separated and least-privilege tested
- [ ] Public access blocked and private network path verified
- [ ] Encryption and independent key escrow/recovery tested
- [ ] Remote Terraform state encrypted, locked and access-restricted
- [ ] Retention, soft delete and legal-hold behavior verified
- [ ] Audit logs, backup-age alerts and cost alerts delivered
- [ ] Remote checksum verification successful
- [ ] Isolated restore and application validation successful
- [ ] Measured RPO/RTO accepted by service owner
- [ ] Rollback and incident contacts documented

## Current repository boundary

The repository contains configuration baselines and CI syntax/validation
checks. It does not have authorized access to customer cloud accounts, DNS,
VPS hosts, secret stores or provider billing/monitoring systems. No live
resource, identity, network, backup schedule or state backend is changed by
this runbook. Provisioning requires environment-specific inputs and explicit
operator approval; credentials must be supplied only through approved secure
integrations, never pasted into GitHub issues or chat.
