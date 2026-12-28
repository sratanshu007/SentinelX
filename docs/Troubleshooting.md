# SentinelX Troubleshooting Guide

Common operational, build, and runtime issues with verified resolutions.

---

## 1. API Refuses to Start in Production (`RuntimeError: Production security check failed`)
- **Cause:** `SENTINELX_ENV=production` triggers `Settings.validate_production_safety()` in [`apps/api/src/sentinelx_api/core/config.py`](../apps/api/src/sentinelx_api/core/config.py).
- **Fix:**
  - Set `JWT_SECRET_KEY` to a unique random value of at least 48 characters without `CHANGE_ME` or `dev-only`.
  - Set `SENTINELX_API_DOCS_ENABLED=false`.
  - Set `COOKIE_SECURE=true` and terminate HTTPS at the reverse proxy.

## 2. `CSRF verification failed` (`403 Forbidden`) on `POST` / `PATCH` / `DELETE`
- **Cause:** Browser cookie auth is active (`sx_access_token`) and the request lacked a matching `X-CSRF-Token` header for `sx_csrf_token`.
- **Fix:**
  - Ensure `NEXT_PUBLIC_API_URL` matches the origin/scheme allowed in `CORS_ORIGINS` (`http://localhost:3000` vs `http://127.0.0.1:3000` must be consistent so cookies are sent with `credentials: "include"`).
  - For headless API clients/curl scripts, use `Authorization: Bearer <access_token>` instead of browser cookies.

## 3. Alembic Migration Fails with `Missing Greenlet` or Driver Errors
- **Cause:** Alembic uses synchronous DB drivers (`postgresql+psycopg://` or `sqlite:///`) configured via `SYNC_DATABASE_URL` in [`migrations/env.py`](../migrations/env.py), whereas FastAPI uses async drivers (`postgresql+asyncpg://` or `sqlite+aiosqlite://`).
- **Fix:** Ensure `SYNC_DATABASE_URL` uses `psycopg` (v3) or `sqlite:///`, never `+asyncpg` or `+aiosqlite`.

## 4. `ModuleNotFoundError` When Running Standalone Scripts (`seed_db.py`, `ml.training.run_pipeline`)
- **Cause:** `sentinelx-api` package was not installed editable in the active virtual environment or command ran outside repository root.
- **Fix:**
  ```bash
  source .venv/bin/activate
  pip install -e apps/api
  ```

## 5. `services/ai-investigation/copilot.py` Import in Custom Runners
- **Note:** Because the folder name `ai-investigation` contains a hyphen, [`apps/api/src/sentinelx_api/api/v1/investigations.py`](../apps/api/src/sentinelx_api/api/v1/investigations.py) loads it via `importlib.util.spec_from_file_location` and registers `sys.modules["sentinelx_ai_copilot"]` before `exec_module(...)` for full Python 3.12/3.13 dataclass compatibility. Always import from `investigations.py` or register `sys.modules` if testing standalone.

## 6. Kafka / Redpanda, S3 / MinIO, or Threat Intel Feeds Disabled
- **Behavior:** When `KAFKA_ENABLED=false`, `S3_ENABLED=false`, or TI API keys are empty, SentinelX gracefully skips external brokers/feeds and continues operating against the primary database and deterministic AI fallback. Verify enabled flags in `/api/v1/integrations` and `.env`.

## 7. WebSocket Live Stream Disconnects
- **Fix:** Check `NEXT_PUBLIC_WS_URL` matches the API host (`ws://localhost:8000/api/v1/ws/events` in dev or `wss://<domain>/api/v1/ws/events` behind TLS proxy) and verify Nginx sets `Upgrade` / `Connection "upgrade"` headers as in [`infrastructure/docker/nginx/reverse-proxy.conf`](../infrastructure/docker/nginx/reverse-proxy.conf).
