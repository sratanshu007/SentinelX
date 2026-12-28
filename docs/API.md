# SentinelX API Reference (`/api/v1`)

Interactive OpenAPI documentation is available at `/docs` in development (`SENTINELX_API_DOCS_ENABLED=true`) and automatically disabled when `SENTINELX_ENV=production` or `SENTINELX_API_DOCS_ENABLED=false`.

## Authentication & Security
- `POST /api/v1/auth/login` — Issues HttpOnly access/refresh cookies, CSRF token (`sx_csrf_token`), and bearer tokens. Enforces Argon2 verification and account lockout.
- `POST /api/v1/auth/refresh` — Rotates refresh session JTI and issues new access tokens.
- `POST /api/v1/auth/logout` — Revokes active user sessions and clears cookies.
- `GET /api/v1/auth/me` — Returns current authenticated user & RBAC permission scopes.
- `POST /api/v1/auth/password-reset-request` & `POST /api/v1/auth/password-reset-confirm`

## Dashboard & Observability
- `GET /api/v1/dashboard/summary?hours=24`
- `GET /api/v1/dashboard/trends?days=7`
- `GET /api/v1/dashboard/health`
- `GET /healthz`, `GET /metrics` (Prometheus exposition)

## Events & Live Monitoring
- `GET /api/v1/events` (paginated, filterable by search, severity, source, hours)
- `POST /api/v1/events/ingest` (single normalized event + optional `X-SentinelX-Signature` HMAC)
- `POST /api/v1/events/ingest/batch` (JSON / Syslog / CEF / Zeek / Suricata batch with DLQ handling)
- `GET /api/v1/events/dlq`, `GET /api/v1/events/export`, `GET /api/v1/events/stream` (SSE), `WS /api/v1/ws/events`

## Detections, Incidents, Investigation & Graph
- `GET /api/v1/detections`, `GET /api/v1/detections/rules`, `POST /api/v1/detections/rules`, `PATCH /api/v1/detections/rules/{id}`, `POST /api/v1/detections/risk-weights`
- `GET /api/v1/incidents`, `POST /api/v1/incidents`, `GET /api/v1/incidents/{id}`, `PATCH /api/v1/incidents/{id}`, `POST /api/v1/incidents/{id}/comments`, `POST /api/v1/incidents/{id}/assign`, `POST /api/v1/incidents/{id}/evidence`
- `POST /api/v1/investigations`, `GET /api/v1/investigations/{id}`, `POST /api/v1/investigations/{id}/ask`
- `GET /api/v1/attack-graph`, `GET /api/v1/attack-graph/incident/{incident_id}`, `POST /api/v1/attack-graph/build/{incident_id}`

## Threat Intel, Assets, ML, Playbooks, Reports & Governance
- `GET /api/v1/threat-intel`, `POST /api/v1/threat-intel/indicators`, `GET /api/v1/threat-intel/sources`
- `GET /api/v1/assets`, `POST /api/v1/assets`, `GET /api/v1/assets/{id}`, `PATCH /api/v1/assets/{id}`
- `GET /api/v1/ml/models`, `GET /api/v1/ml/models/{id}/metrics`, `POST /api/v1/ml/training-runs`, `POST /api/v1/ml/predict`, `POST /api/v1/ml/models/{id}/promote`
- `GET /api/v1/playbooks`, `POST /api/v1/playbooks/{id}/execute`, `GET /api/v1/approvals`, `POST /api/v1/approvals/{id}/decide`
- `GET /api/v1/reports`, `POST /api/v1/reports/generate`, `GET /api/v1/reports/{id}/download`
- `GET /api/v1/admin/users`, `POST /api/v1/admin/users`, `PATCH /api/v1/admin/users/{id}`, `GET /api/v1/admin/audit-logs`
