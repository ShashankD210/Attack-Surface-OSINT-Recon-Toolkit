# Workload identity, staging recovery and operational evidence

This runbook converts the repository's provider-neutral readiness gates into operator-executable setup and acceptance steps. It is a configuration guide, not an account-specific deployment. The repository has no access to AWS/Azure/GCP tenants, DNS, secret stores, VPS hosts or staging databases. Do not interpret examples as deployed resources.

## 1. GitHub Actions workload identity prerequisites

Use GitHub OIDC token exchange for short-lived cloud credentials. Do not add static cloud access keys to repository or environment secrets. Create separate cloud roles/service principals for staging deployment, backup writing and restore operations.

The current staging acceptance workflow is read-only and does not request id-token: write; keep it that way. Add OIDC permissions only to a future, separately reviewed deployment workflow that actually needs provider access.

Repository identity values:
- Repository: ShashankD210/Attack-Surface-OSINT-Recon-Toolkit
- OIDC issuer: https://token.actions.githubusercontent.com
- AWS audience: sts.amazonaws.com
- Azure audience: api://AzureADTokenExchange
- GitHub environment subject: repo:ShashankD210/Attack-Surface-OSINT-Recon-Toolkit:environment:staging-aws (replace suffix per provider)
- Protected-branch subject if not using an environment: repo:ShashankD210/Attack-Surface-OSINT-Recon-Toolkit:ref:refs/heads/main

Prefer environment subjects with required reviewers and deployment branch restrictions. Never trust all branches, all repositories, pull-request subjects, or wildcard repository names. Validate actual sub and aud claims from a test token before granting access. Never log or publish the token.

## 2. AWS IAM OIDC role

Create an IAM OIDC identity provider for the GitHub issuer with audience sts.amazonaws.com. Create distinct roles for staging deploy, backup writer and restore operator. Example trust policy for a role used only by the protected staging-aws GitHub Environment:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {
      "Federated": "arn:aws:iam::<ACCOUNT_ID>:oidc-provider/token.actions.githubusercontent.com"
    },
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {
      "StringEquals": {
        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
        "token.actions.githubusercontent.com:sub": "repo:ShashankD210/Attack-Surface-OSINT-Recon-Toolkit:environment:staging-aws"
      }
    }
  }]
}
```

Replace the account placeholder only in the AWS console/change ticket; do not commit real account identifiers. Attach a separate least-privilege permission policy. Restrict the backup writer to the designated bucket/prefix and required object-write/multipart operations. It must not delete objects, versions, buckets or keys. A restore role should read the approved backup prefix and have only required KMS decrypt permissions. Keep role creation, iam:PassRole, bucket policy changes and KMS administration outside routine workload roles.

For private S3 access, require TLS in the bucket policy, keep S3 Block Public Access enabled, and add VPC endpoint restrictions only after validating the restore path. Configure CloudTrail data events and alert on unexpected deletes, denied access and key-policy changes.

## 3. Azure federated managed identity

Create a user-assigned managed identity (or approved application registration) for each role boundary. Add a federated identity credential with:
- Issuer: https://token.actions.githubusercontent.com
- Subject: repo:ShashankD210/Attack-Surface-OSINT-Recon-Toolkit:environment:staging-azure
- Audience: api://AzureADTokenExchange

Assign narrowly scoped data-plane roles at the specific storage container/resource scope. Keep role assignment administration, subscription owner, storage account key access and Key Vault administration separate. The Terraform baseline disables shared-key authorization and public network access. Before transfer, provision the private endpoint, private DNS zone, VNet link and required routes/firewall rules; verify name resolution from the workload subnet. Do not temporarily enable public network access as a workaround.

Use separate identities for backup writing and restore reading. Configure storage diagnostics and alert on deletes, authorization failures and changes to network or retention settings. Validate soft-delete, version retention and immutability with the data owner before enabling it.

## 4. Google Cloud Workload Identity Federation

Create a Workload Identity Pool and OIDC provider with issuer https://token.actions.githubusercontent.com. Configure attribute mappings for GitHub repository and subject, and restrict the provider with an attribute condition to the exact repository and protected environment subject. Example condition concept (adapt to the provider's mapping):

```text
assertion.repository == 'ShashankD210/Attack-Surface-OSINT-Recon-Toolkit' &&
assertion.sub == 'repo:ShashankD210/Attack-Surface-OSINT-Recon-Toolkit:environment:staging-gcp'
```

Use the provider's generated audience and documented GitHub OIDC attribute mappings; do not assume AWS audience settings apply to GCP. Grant roles/iam.workloadIdentityUser only to the exact repository/environment principalSet, then impersonate a dedicated service account. Use separate service accounts for staging deploy, backup writer and restore. Grant the writer only required object create/list permissions and restore only read permissions. Keep bucket IAM, retention-policy administration, KMS and service-account administration separate. Enforce public access prevention and uniform bucket-level access.

Enable Cloud Audit Logs data access where required. Use CMEK only with a documented restore identity and tested key recovery. Do not lock bucket retention until legal, security and recovery owners approve its irreversible implications.

## 5. GitHub environment protection

Create GitHub Environments named staging-aws, staging-azure, staging-gcp and staging-vps. For each:
1. Add at least one required reviewer (prefer two-person approval for cloud apply or restore).
2. Restrict deployment branches to the protected release branch or explicitly approved deployment branches.
3. Keep secrets and variables empty until a reviewed workflow needs them. Prefer OIDC and secret-manager references over static keys.
4. Do not allow untrusted fork pull requests to access environment credentials.
5. Review deployment history and remove stale reviewers/branches regularly.

The current multi-platform staging acceptance workflow selects these environments and runs a bounded GET-only probe. It does not deploy, provision, test database isolation, exercise backup storage or use OIDC. Do not add cloud credentials to this probe.

## 6. VPS staging hardening and rollback

Before installing the application, record host owner, provider, region, OS image, public IP/DNS, firewall rules, disk layout, backup target, monitoring destination and recovery contact in the private change record.

Minimum host controls:
- Supported OS with security updates enabled; restrict SSH to approved admin networks and require SSH keys plus MFA at the access layer.
- Host firewall denies inbound traffic by default; expose only HTTPS and restricted SSH. PostgreSQL, queue, metrics and admin ports must not listen publicly.
- Dedicated unprivileged service accounts for web, workers and backup. Secrets are root-owned/systemd credentials or secret-manager mounts, not world-readable env files, shell history or command-line arguments.
- TLS reverse proxy, security headers, access/error log rotation, disk/memory monitoring, time synchronization and audit logging.
- Immutable image digest and versioned release directory; retain the last known-good release and its configuration reference.
- Encrypted off-host backups, verified remote checksum and tested restore-key escrow. A second copy on the same VPS is not disaster recovery.

Release/rollback:
1. Confirm a recent verified encrypted backup and retain its checksum.
2. Record current image digest/release and database migration version.
3. Deploy the candidate image to a new versioned release or isolated service.
4. Run migrations as the dedicated migration identity only, after approval.
5. Run HTTPS health probe, tenant isolation tests, worker restart/cancel/lease tests and backup/restore checks.
6. Switch traffic only after acceptance; keep the previous release intact.
7. On failure, stop candidate traffic, preserve logs, switch to the previous release, and validate application/database compatibility.
8. Never reverse an applied migration by manually editing schema. Use a reviewed forward migration or restore the pre-change backup to a separate database and validate before cutover.
9. Record rollback time, service recovery time, data-loss window and owner approval. Rollback is incomplete until tenant and worker checks pass.

## 7. RPO/RTO restore rehearsal record

Run in a disposable isolated environment. Never test destructive restore commands against production. Capture:

| Field | Evidence |
| --- | --- |
| Environment/provider | Non-production account/project/subscription and region |
| Source backup | Backup ID, UTC creation time, archive size |
| Integrity | Local and remote SHA-256 verification |
| Encryption | age recipient/key identifier; never private key/passphrase |
| Key recovery | Escrow reference, authorized operator and result |
| Restore target | Disposable database identifier and PostgreSQL version |
| Restore start/end | UTC timestamps from authorization to completed restore |
| Validation | Migration ledger, schema checks, tenant counts and application smoke |
| RPO observed | Time between latest committed test transaction and restored state |
| RTO observed | Elapsed time from restore authorization to validated readiness |
| Exceptions | Missing objects, failed decrypt, corruption, retries or manual steps |
| Approval | Database owner, service owner and recovery operator |

For meaningful RPO, write a uniquely timestamped synthetic transaction before the backup cycle, then determine the newest committed marker present after restore. The observed data-loss window is the time between the latest committed marker before the incident cutoff and the newest marker recovered. Do not claim an RPO from backup frequency alone. For RTO, start timing at documented restore authorization and stop only after database, application and tenant isolation validation pass. Repeat under realistic database size and network conditions.

## 8. Key escrow and recovery

Maintain age private identity material in approved offline or enterprise secret escrow with at least two-person access control. Keep the public recipient in backup configuration; do not place the private identity in the repository, workflow logs or the same storage account as ciphertext. Record key identifier, custodians, access procedure, rotation date, recovery test date and dependent backup ranges in the restricted operations register.

At least quarterly and after custodian/key changes, retrieve the escrowed identity using the approved procedure and decrypt a selected backup into an isolated location. Verify archive checksum before decrypt, verify database integrity after restore, then securely remove disposable plaintext. If key recovery fails, stop retention deletion, preserve backup versions and escalate. Never rotate away the only key capable of decrypting retained backups.

## 9. Legal-hold synchronization

The authoritative legal-hold register is the source of truth. Filesystem .legal-hold markers used by artifact retention are enforcement inputs, not independent legal decisions. PostgreSQL retention state, filesystem markers and offsite object retention must be synchronized through an audited operator process.

For each hold/release change:
1. Obtain the authorized legal/compliance decision and stable case reference in the restricted system. Do not put confidential case details in Git.
2. Resolve affected tenant and attempt/artifact scope from authoritative database records; verify mapping with a second operator.
3. Apply the corresponding tenant-root or attempt-level marker using the approved host process. Ensure marker ownership/permissions prevent service accounts from removing it.
4. Update authoritative PostgreSQL legal-hold state and verify retention observes the same state. If DB and filesystem disagree, fail closed: suspend pruning for the affected tenant.
5. Apply matching retention/legal-hold controls to offsite object storage. Verify object versions and encryption keys remain available.
6. Run retention in dry-run mode and inspect exact candidates. Do not use apply until hold scope and candidates are signed off.
7. Record timestamps, operator identities, case reference, scope, verification and approval in the restricted audit register.

For release, repeat the two-person process and remove markers only after authoritative register and database state are updated. Never infer hold expiry from file age. Pause retention cleanup whenever authoritative state cannot be reached or reconciled.

## 10. Readiness exit criteria

- [ ] OIDC/federation trust limited to exact repository and protected environment
- [ ] Separate least-privilege writer, restore and deploy identities tested
- [ ] Private storage/network path verified from actual workload
- [ ] GitHub environment reviewers and branch restrictions configured
- [ ] Backup encrypted client-side and remote checksum verified
- [ ] Escrowed key recovery tested by authorized operators
- [ ] Isolated restore and application/tenant checks passed
- [ ] RPO/RTO measured and formally accepted
- [ ] Legal-hold register, PostgreSQL, filesystem and object retention reconciled
- [ ] VPS host hardening and rollback tested, where applicable
- [ ] Audit logs, backup-age, restore-failure and cost alerts delivered
- [ ] Evidence and accountable owners recorded in approved operations system

Do not mark items complete based solely on repository CI. Cloud identity creation, endpoint/DNS changes, host deployment, restore and legal-hold operations require access to the real environment and authorized operator approval.
