#!/usr/bin/env bash
# Schedule the repository's age-encrypted PostgreSQL backup implementation.
set -Eeuo pipefail
umask 077

: "${AST_DATABASE_URL:?AST_DATABASE_URL must be supplied by the secret manager}"
: "${AST_BACKUP_AGE_RECIPIENT:?AST_BACKUP_AGE_RECIPIENT must be configured}"
AST_BACKUP_DIR="${AST_BACKUP_DIR:-/var/backups/ast/postgres}"
AST_BACKUP_RETENTION_DAYS="${AST_BACKUP_RETENTION_DAYS:-30}"

if [[ ! "$AST_BACKUP_RETENTION_DAYS" =~ ^[0-9]+$ ]] ||
   (( AST_BACKUP_RETENTION_DAYS < 7 || AST_BACKUP_RETENTION_DAYS > 3650 )); then
  echo "AST_BACKUP_RETENTION_DAYS must be between 7 and 3650" >&2
  exit 2
fi
AST_PYTHON="${AST_PYTHON:-/opt/ast/venv/bin/python}"
if [[ ! -x "$AST_PYTHON" ]]; then
  echo "AST_PYTHON must point to the installed project virtualenv interpreter" >&2
  exit 2
fi
mkdir -p -m 0700 "$AST_BACKUP_DIR"
chmod 0700 "$AST_BACKUP_DIR"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
archive="$AST_BACKUP_DIR/ast-$stamp.dump.age"

# This module encrypts before publication, writes a checksum sidecar atomically,
# and refuses to overwrite an existing archive or sidecar.
"$AST_PYTHON" -m scripts.postgres_encrypted_backup backup \
  --output "$archive" --recipient "$AST_BACKUP_AGE_RECIPIENT"

# Prune only completed encrypted archives and their checksum sidecars.
find "$AST_BACKUP_DIR" -maxdepth 1 -type f \
  -name 'ast-*.dump.age' -mtime "+$AST_BACKUP_RETENTION_DAYS" -print0 |
while IFS= read -r -d '' old_archive; do
  rm -f -- "$old_archive" "$old_archive.sha256"
done

echo "Encrypted PostgreSQL backup created: $archive"
