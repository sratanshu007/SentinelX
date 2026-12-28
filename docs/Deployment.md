# SentinelX Deployment & Configuration Guide

SentinelX can run as a multi-service Docker Compose stack (PostgreSQL, Redis, Redpanda/Kafka, MinIO, MLflow, FastAPI API, Celery Worker, Next.js Web, Prometheus, Grafana, and optional OpenSearch / Nginx) or locally during development without Docker.

---

## 1. Environment Configuration (`.env.example`)

Copy [`.env.example`](../.env.example) to `.env` before deployment and replace **all** `CHANGE_ME_*` placeholders.

| Variable | Default (`.env.example`) | Production Guidance |
| --- | --- | --- |
| `SENTINELX_ENV` | `development` | Set to `production` |
| `SENTINELX_LOG_LEVEL` | `INFO` | `INFO` or `WARNING` |
| `SENTINELX_LOG_FORMAT` | `json` | Keep `json` for log shippers |
| `SENTINELX_API_DOCS_ENABLED` | `true` | **Must be `false`** in production |
| `SENTINELX_DEMO_MODE` | `true` | Set `false` when using real customer data |
| `DATABASE_URL` | `postgresql+asyncpg://...` | Managed TLS Postgres URI |
| `SYNC_DATABASE_URL` | `postgresql+psycopg://...` | Sync URI used by Alembic migrations |
| `POSTGRES_DB` / `POSTGRES_USER` / `POSTGRES_PASSWORD` | `sentinelx` / `sentinelx` / placeholder | Strong unique password |
| `REDIS_URL` | `redis://redis:6379/0` | Password-protected Redis / TLS (`rediss://`) |
| `CELERY_BROKER_URL` / `CELERY_RESULT_BACKEND` | Redis DB `/1` and `/2` | Same Redis cluster with auth |
| `KAFKA_ENABLED` | `false` (`true` in compose `api` env) | Set `true` when Kafka/Redpanda broker is available |
| `KAFKA_BOOTSTRAP_SERVERS` | `redpanda:9092` | Broker addresses |
| `KAFKA_EVENTS_TOPIC` / `KAFKA_DLQ_TOPIC` | `sentinelx.security.events` / `.dlq` | Topic names |
| `S3_ENABLED` | `false` | `true` to store artifacts in MinIO/S3 |
| `S3_ENDPOINT_URL` / `S3_ACCESS_KEY` / `S3_SECRET_KEY` | MinIO defaults | Object storage endpoint + credentials |
| `S3_BUCKET_EVIDENCE` / `S3_BUCKET_REPORTS` | `sentinelx-evidence` / `sentinelx-reports` | Bucket names |
| `OPENSEARCH_ENABLED` | `false` | Enable `--profile search` when needed |
| `OPENSEARCH_URL` / `OPENSEARCH_INDEX_PREFIX` | `http://opensearch:9200` / `sentinelx-events` | Cluster URI |
| `JWT_SECRET_KEY` | placeholder | Generate 64+ char random secret (`openssl rand -hex 32`) |
| `JWT_ALGORITHM` | `HS256` | `HS256` |
| `ACCESS_TOKEN_EXPIRE_MINUTES` / `REFRESH_TOKEN_EXPIRE_DAYS` | `20` / `7` | Short-lived access tokens |
| `COOKIE_SECURE` / `COOKIE_SAMESITE` | `false` / `lax` | **Must set `COOKIE_SECURE=true`** over HTTPS in prod |
| `CORS_ORIGINS` | `http://localhost:3000,http://127.0.0.1:3000` | Exact HTTPS dashboard origins |
| `AUTH_MAX_FAILED_ATTEMPTS` / `AUTH_LOCKOUT_MINUTES` | `5` / `15` | Lockout policy |
| `INGEST_HMAC_SECRET` | placeholder | Shared HMAC secret for signed collectors |
| `LLM_PROVIDER` / `LLM_MODEL` | `deterministic` / `gpt-4o-mini` | `deterministic`, `openai`, `anthropic`, or `ollama` |
| `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` / `OLLAMA_BASE_URL` | empty / Docker host URL | Supply only for chosen LLM provider |
| `ABUSEIPDB_API_KEY` / `VIRUSTOTAL_API_KEY` / `ALIENVAULT_OTX_API_KEY` | empty | Optional external threat intel APIs |
| `MISP_URL` / `MISP_API_KEY` / `TAXII_SERVER_URL` | empty | Must use `https://` public/approved hosts |
| `MLFLOW_TRACKING_URI` / `ML_MODELS_DIR` | `http://mlflow:5000` / `./ml/models` | MLflow tracking URI & persisted volume |
| `OTEL_EXPORTER_OTLP_ENDPOINT` / `SENTRY_DSN` / `PROMETHEUS_ENABLED` | empty / empty / `true` | Observability endpoints |
| `NEXT_PUBLIC_API_URL` / `NEXT_PUBLIC_WS_URL` / `API_INTERNAL_URL` | localhost `8000` / `api:8000` | HTTPS / WSS URLs behind reverse proxy |

---

## 2. Full Stack via Docker Compose

Definition: [`docker-compose.yml`](../docker-compose.yml).

```bash
cp .env.example .env
# Edit .env with strong JWT_SECRET_KEY, POSTGRES_PASSWORD, S3 keys, etc.

# 1. Build and start core stack (Postgres, Redis, Redpanda, MinIO, MLflow, API, Worker, Web, Prometheus, Grafana)
docker compose up --build -d

# 2. Apply PostgreSQL migrations
docker compose exec api alembic -c migrations/alembic.ini upgrade head

# 3. Seed synthetic demo SOC dataset and train baseline ML models
docker compose exec api python3 infrastructure/scripts/seed_db.py
```

Optional profiles:
- OpenSearch: `docker compose --profile search up -d`
- Nginx Reverse Proxy: `docker compose --profile prod-proxy up -d` (see [`infrastructure/docker/nginx/reverse-proxy.conf`](../infrastructure/docker/nginx/reverse-proxy.conf); add TLS certificates and HTTPS `server { listen 443 ssl; ... }` termination for production).

Ports exposed in dev compose:
- Web UI: `http://localhost:3000`
- FastAPI API / Docs: `http://localhost:8000` (`/api/v1`, `/healthz`, `/readyz`, `/metrics`)
- Prometheus: `http://localhost:9090`
- Grafana: `http://localhost:3001`
- MLflow UI: `http://localhost:5000`
- MinIO Console: `http://localhost:9001`

---

## 3. Local Development Startup (Without Docker)

For hosts without Docker/PostgreSQL installed locally, SentinelX supports isolated SQLite + `aiosqlite` development mode:

```bash
# Terminal 1 — Backend API
cd sentinelx
source .venv/bin/activate
export DATABASE_URL="sqlite+aiosqlite:///./sentinelx_dev.db"
export SYNC_DATABASE_URL="sqlite:///./sentinelx_dev.db"
export MLFLOW_TRACKING_URI="./mlruns"
alembic -c migrations/alembic.ini upgrade head
python3 infrastructure/scripts/seed_db.py
uvicorn sentinelx_api.main:app --app-dir apps/api/src --host 127.0.0.1 --port 8000 --reload

# Terminal 2 — Frontend Next.js App
cd sentinelx/apps/web
npm run dev
```

Demo seed credentials (`sentinelx_demo_mode=true`):
- Super Admin: `superadmin@sentinelx.local` / `SentinelX!DevAdmin2026`
- Org Admin: `admin@sentinelx.local` / `SentinelX!OrgAdmin2026`
- SOC Manager: `manager@sentinelx.local` / `SentinelX!SocMgr2026`
- Lead Analyst: `analyst@sentinelx.local` / `SentinelX!Analyst2026`
- Compliance Auditor: `auditor@sentinelx.local` / `SentinelX!Auditor2026`

---

## 4. Backup & Restore

- **Backup Postgres + ML model artifacts:**
  ```bash
  ./infrastructure/scripts/backup.sh ./backups
  ```
- **Restore Postgres from custom-format dump:**
  ```bash
  ./infrastructure/scripts/restore.sh ./backups/sentinelx_<timestamp>.dump
  ```
