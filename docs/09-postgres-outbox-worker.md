# PostgreSQL outbox worker

The worker orchestration in scripts/postgres_outbox_worker.py processes one
tenant batch using a verified user ID, selected organization ID, and live
session epoch. Provider handlers and reconcilers are injected by the deployment;
provider credentials must come from a secret manager and never from queue data.

Claims use the existing SKIP LOCKED lease mechanism. Acknowledgement and retry
operations are fenced by the lease token and session epoch. Ambiguous provider
POST outcomes must raise AmbiguousProviderResult. The worker calls the provider
reconciler before acknowledging; if no matching remote ticket is found, the
event is dead-lettered rather than blindly replayed.

This module is not a production deployment by itself. Continuous worker
supervision, concrete Jira/ServiceNow handlers, remote reconciliation queries,
secret-manager integration, provider credentials, and staging validation remain
deployment tasks.
