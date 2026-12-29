#!/usr/bin/env bash
# Prune only aged per-attempt tenant worker directories. Dry-run is the default.
set -Eeuo pipefail
umask 077

AST_ARTIFACT_ROOT="${AST_ARTIFACT_ROOT:?AST_ARTIFACT_ROOT must be set}"
AST_ARTIFACT_RETENTION_DAYS="${AST_ARTIFACT_RETENTION_DAYS:-30}"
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
base="/var/lib/ast/tenant-queue"
if [[ -L "$AST_ARTIFACT_ROOT" || ! -d "$AST_ARTIFACT_ROOT" ]]; then
  echo "artifact root must be an existing, non-symlink directory" >&2
  exit 2
fi
root="$(realpath -e -- "$AST_ARTIFACT_ROOT")"
case "$root" in
  "$base"/*) ;;
  *) echo "artifact root must be a tenant directory under $base" >&2; exit 2 ;;
esac
if [[ "$(dirname -- "$root")" != "$base" ]]; then
  echo "artifact root must be exactly one tenant directory below $base" >&2
  exit 2
fi

find -P "$root" -mindepth 1 -maxdepth 1 -type d -name '*-attempt-*' \\
  -mtime "+$AST_ARTIFACT_RETENTION_DAYS" -print0 |
while IFS= read -r -d '' candidate; do
  if [[ "$mode" == "--apply" ]]; then
    rm -rf --one-file-system -- "$candidate"
    printf 'pruned %s\\n' "$candidate"
  else
    printf 'would prune %s\\n' "$candidate"
  fi
done
