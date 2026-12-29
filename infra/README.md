# Infrastructure-as-code starter baselines

These Terraform roots are intentionally narrow **backup-storage baselines** for
AWS, Azure and Google Cloud. They do not deploy the application, database,
network, identity federation, private endpoints, monitoring, or DNS. The VPS
path remains the existing Compose/systemd blueprint in
[docs/17-multi-platform-staging.md](../docs/17-multi-platform-staging.md).

The operational rollout, restore, incident and provider-readiness gates are
documented in [docs/18-multicloud-backup-operations.md](../docs/18-multicloud-backup-operations.md).

The implementation-level OIDC federation, protected GitHub Environments, VPS
rollback, RPO/RTO measurement, key escrow and legal-hold synchronization steps
are in [docs/19-workload-identity-staging-recovery.md](../docs/19-workload-identity-staging-recovery.md).

## Safety contract

- Run from a dedicated non-production account/project/subscription first.
- Authenticate with short-lived workload identity or an operator SSO session;
  never put credentials in tfvars, source control, or CI variables.
- Review `terraform plan` and provider costs before any apply. This repository
  does not apply infrastructure automatically.
- Use an encrypted remote state backend with locking and tightly scoped access
  before shared/team use. Local state is not suitable for team or production use.
- Supply names and identifiers using ignored local tfvars or environment
  variables. Do not commit real tenant, account, subscription, project, or
  resource identifiers.
- Restrict bucket access to the backup writer and separately controlled restore
  identity. Application runtime identities must not have backup deletion rights.
- The application backup archive must still be encrypted client-side with age
  before upload. Provider-side encryption is an additional layer, not a
  replacement for age encryption or key escrow.
- Configure and verify private connectivity before use. Azure template disables
  public network access; create an approved private endpoint and DNS path before
  attempting data transfer. AWS/GCP bucket access must be constrained by
  organization IAM and network policy.

## Provider roots

| Directory | Baseline controls |
| --- | --- |
| `aws-backup/` | S3 public-access block, server-side encryption, versioning, deny insecure transport |
| `azure-backup/` | HTTPS/TLS 1.2, no public blob access, shared-key auth disabled, infrastructure encryption, versioning and soft delete |
| `gcp-backup/` | Uniform bucket access, public-access prevention, versioning, soft delete, prevent-destroy lifecycle guard |

Provider APIs and policies evolve. Pin provider versions, review provider
release notes, and run `terraform init -backend=false`, `terraform fmt -check
-recursive`, and `terraform validate` for each root before planning.

## Plan/apply procedure

1. Configure provider authentication using the provider's supported short-lived
   identity flow.
2. Create a private, encrypted remote state backend outside this module.
3. Write local variables to a non-committed tfvars file and verify the target
   account/project/subscription.
4. Run init, fmt, validate and plan from the selected provider directory.
5. Have a second operator review the plan, IAM boundaries, retention, region,
   costs and recovery design.
6. Apply only after the explicit change approval required by the environment.
7. Test upload, checksum verification, restore and key recovery before calling
   the destination operational.

No Terraform apply, cloud account discovery, or live resource mutation was
performed by this change. The templates are reviewable starting points, not
certification of a compliant backup environment.
