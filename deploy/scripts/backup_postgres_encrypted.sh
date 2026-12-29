#!/usr/bin/env bash
# Encrypted, verified PostgreSQL logical backup. Requires postgresql-client and age.
set -Eeuo pipefail
umask 077

: "${AST_DATABASE_URL:?AST_DATABASE_URL must be supplied by the secret manager}"
: "${AGE_RECIPIENT:?AGE_RECIPIENT must be a configured age public recipient}"
AST_BACKUP_DIR="${AST_BACKUP_DIR:-/var/backups/ast/postgres}"
AST_BACKUP_RETENTION_DAYS="${AST_BACKUP_RETENTION_DAYS:-30}"

if [[ ! "$AST_BACKUP_RETENTION_DAYS" =~ ^[0-9]+$ ]] ||
   (( AST_BACKUP_RETENTION_DAYS < 7 || AST_BACKUP_RETENTION_DAYS > 3650 )); then
  echo "AST_BACKUP_RETENTION_DAYS must be between 7 and 3650" >&2
  exit 2
fi
command -v age >/dev/null
command -v sha256sum >/dev/null
command -v python >/dev/null
mkdir -p -m 0700 "$AST_BACKUP_DIR"
chmod 0700 "$AST_BACKUP_DIR"
stage="$(mktemp -d "$AST_BACKUP_DIR/.staging.XXXXXX")"
cleanup() { rm -rf -- "$stage"; }
trap cleanup EXIT

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
plain="$stage/ast-$stamp.dump"
encrypted_tmp="$stage/ast-$stamp.dump.age.partial"
final="$AST_BACKUP_DIR/ast-$stamp.dump.age"

python -m scripts.postgres_backup backup --output "$plain"
python -m scripts.postgres_backup verify --backup "$plain"
age --encrypt --recipient "$AGE_RECIPIENT" --output "$encrypted_tmp" "$plain"
chmod 0600 "$encrypted_tmp"
mv -- "$encrypted_tmp" "$final"
(
  cd "$AST_BACKUP_DIR"
  sha256sum "$(basename "$final")" > "$(basename "$final").sha256.partial"
  chmod 0600 "$(basename "$final").sha256.partial"
  mv -- "$(basename "$final").sha256.partial" "$(basename "$final").sha256"
)

# Prune only completed encrypted archives and their checksum sidecars.
find "$AST_BACKUP_DIR" -maxdepth 1 -type f \\
  -name 'ast-*.dump.age' -mtime "+$AST_BACKUP_RETENTION_DAYS" -print0 |
while IFS= read -r -d '' archive; do
  rm -f -- "$archive" "$archive.sha256"
done

echo "Encrypted PostgreSQL backup created: $final"
