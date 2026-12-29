#!/usr/bin/env bash
# Prune only aged per-attempt tenant worker directories. Dry-run is the default.
# A .legal-hold marker in the tenant root protects every attempt; a marker in
# an individual attempt protects only that attempt. Markers are operator-owned
# and must track the authoritative retention/legal-hold decision.
set -Eeuo pipefail
umask 077

AST_ARTIFACT_ROOT="${AST_ARTIFACT_ROOT:?AST_ARTIFACT_ROOT must be set}"
AST_ARTIFACT_RETENTION_DAYS="${AST_ARTIFACT_RETENTION_DAYS:-30}"
AST_ARTIFACT_BASE="${AST_ARTIFACT_BASE:-/var/lib/ast/tenant-queue}"
mode="${1:---dry-run}"
if [[ "$mode" != "--dry-run" && "$mode" != "--apply" ]]; then
  echo "usage: $0 [--dry-run|--apply]" >&2
  exit 2
fi
if [[ ! "$AST_ARTIFACT_RETENTION_DAYS" =~ ^[0-9]+$ ]] ||
   (( AST_ARTIFACT_RETENTION_DAYS < 7 || AST_ARTIFACT_RETENTION_DAYS > 3650 )); then
  echo "AST_ARTIFACT_RETENTION_DAYS must be between 7 and 3650" >&2
  exit 2
fi
if [[ "$AST_ARTIFACT_BASE" != /* || -L "$AST_ARTIFACT_BASE" || ! -d "$AST_ARTIFACT_BASE" ]]; then
  echo "artifact base must be an existing absolute, non-symlink directory" >&2
  exit 2
fi
base="$(realpath -e -- "$AST_ARTIFACT_BASE")"
if [[ -L "$AST_ARTIFACT_ROOT" || ! -d "$AST_ARTIFACT_ROOT" ]]; then
  echo "artifact root must be an existing, non-symlink directory" >&2
  exit 2
fi
root="$(realpath -e -- "$AST_ARTIFACT_ROOT")"
case "$root" in
  "$base"/*) ;;
  *) echo "artifact root must be a tenant directory under the artifact base" >&2; exit 2 ;;
esac
if [[ "$(dirname -- "$root")" != "$base" ]]; then
  echo "artifact root must be exactly one tenant directory below the artifact base" >&2
  exit 2
fi

# Fail closed for tenant-wide legal holds before enumerating deletion targets.
if [[ -e "$root/.legal-hold" || -L "$root/.legal-hold" ]]; then
  printf 'retention skipped: tenant legal-hold marker present (%s)\n' "$root"
  exit 0
fi

find -P "$root" -mindepth 1 -maxdepth 1 -type d -name '*-attempt-*' \
  -mtime "+$AST_ARTIFACT_RETENTION_DAYS" -print0 |
while IFS= read -r -d '' candidate; do
  # An attempt-level marker protects selected evidence without disabling
  # retention for unrelated attempts belonging to the same tenant.
  if [[ -e "$candidate/.legal-hold" || -L "$candidate/.legal-hold" ]]; then
    printf 'retention skipped: attempt legal-hold marker present (%s)\n' "$candidate"
    continue
  fi
  if [[ "$mode" == "--apply" ]]; then
    rm -rf --one-file-system -- "$candidate"
    printf 'pruned %s\n' "$candidate"
  else
    printf 'would prune %s\n' "$candidate"
  fi
done
