#!/usr/bin/env bash
set -euo pipefail

DUMP_FILE="${1:?Usage: restore.sh <path-to-dump-file>}"
if [ ! -f "${DUMP_FILE}" ]; then
  echo "Backup dump file not found: ${DUMP_FILE}" >&2
  exit 1
fi

echo "Restoring PostgreSQL database from ${DUMP_FILE}..."
cat "${DUMP_FILE}" | docker compose exec -T postgres pg_restore -U "${POSTGRES_USER:-sentinelx}" -d "${POSTGRES_DB:-sentinelx}" --clean --if-exists
echo "Restore complete."
