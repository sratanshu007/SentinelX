# Contributing to SentinelX

Thank you for contributing to SentinelX. All changes must preserve tenant isolation, RBAC enforcement, epistemic clarity (`observed_fact`, `ml_prediction`, `ai_hypothesis`, `analyst_conclusion`), and automated test coverage.

---

## 1. Repository Layout

```text
sentinelx/
├── apps/
│   ├── api/                 # FastAPI backend, SQLAlchemy models, Alembic integration, API v1
│   └── web/                 # Next.js App Router dark-mode SOC platform
├── services/
│   ├── ingestion/           # Multi-format event normalizer & Kafka bridge
│   ├── detection/           # Rule engine & explainable risk scoring engine
│   ├── ai-investigation/    # Evidence-grounded RAG Copilot & sanitizer
│   └── ml-training/         # Celery background training worker
├── ml/                      # Synthetic dataset generator, feature extractor, trainers, drift detection
├── migrations/              # Alembic configuration & schema revisions
├── infrastructure/          # Worker Dockerfile, Nginx proxy, Prometheus/Grafana/OTEL, backup/restore scripts
├── packages/shared-schemas/ # Shared JSON contract schemas
├── tests/                   # unit/, integration/, security/, e2e/
└── docs/                    # Architecture, API, Database, ML, AI, Security, Deployment, Troubleshooting
```

---

## 2. Development Setup

```bash
# Python backend & ML environment
python3 -m venv .venv
source .venv/bin/activate
pip install -r apps/api/requirements.txt
pip install -e apps/api

# Next.js frontend
cd apps/web
npm ci
```

---

## 3. Quality Gates Before Submitting Changes

1. **Schema changes** must add an Alembic migration under `migrations/versions/` cleanly upgradeable with `alembic -c migrations/alembic.ini upgrade head`.
2. **Backend lint & tests:**
   ```bash
   ruff check apps/api services ml tests infrastructure
   pytest tests/unit tests/integration tests/security -v
   ```
3. **Frontend typecheck & build:**
   ```bash
   cd apps/web
   npx tsc --noEmit
   npm run build
   ```
4. **Security checklist:**
   - Every new API route declares `require_permissions(...)` and enforces `organization_id` scoping.
   - No secrets, tokens, or API keys are returned in responses or logged in plain text.
   - Any response automation must respect `dry_run` and explicit human approval.
   - External URLs must pass `validate_external_ti_url` SSRF checks.
