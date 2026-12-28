#!/usr/bin/env bash
set -euo pipefail

BACKUP_DIR="${1:-./backups}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "${BACKUP_DIR}"

echo "Backing up PostgreSQL database..."
docker compose exec -T postgres pg_dump -U "${POSTGRES_USER:-sentinelx}" -d "${POSTGRES_DB:-sentinelx}" -Fc > "${BACKUP_DIR}/sentinelx_${TIMESTAMP}.dump"

echo "Backing up ML models manifest..."
tar -czf "${BACKUP_DIR}/sentinelx_models_${TIMESTAMP}.tar.gz" ml/models

echo "Backup written cleanly to ${BACKUP_DIR}/sentinelx_${TIMESTAMP}.dump"
