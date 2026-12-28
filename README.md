# SentinelX — Autonomous Cybersecurity Intelligence & AI-Powered SOC Platform

SentinelX is an enterprise-grade, modular Security Operations Center (SOC) platform built with FastAPI, PostgreSQL, Alembic, Redis/Celery, Redpanda/Kafka adapters, scikit-learn / XGBoost / PyTorch / SHAP / MLflow, and a Next.js App Router dark-mode console.

## Epistemic & Safety Principles

SentinelX strictly separates telemetry and analytical claims into four distinct epistemic states:

1. **Observed Fact** (`observed_fact`): Normalized security events, timestamps, IPs, ports, and stored IOC records.
2. **ML Prediction** (`ml_prediction`): Probabilistic anomaly scores (Isolation Forest), supervised probabilities + SHAP attributions (XGBoost), and experimental sequence alerts (PyTorch GRU). Never labeled as a confirmed attack automatically.
3. **AI Hypothesis** (`ai_hypothesis`): Evidence-grounded investigation summaries citing stored `[EV-...]` IDs and noting missing evidence gaps.
4. **Analyst Conclusion** (`analyst_conclusion`): Verified conclusions explicitly authored by authorized SOC analysts.

All destructive response playbooks default to `dry_run=True` and enforce human approval before live authorization.

## Repository Structure

```
sentinelx/
  apps/
    api/                  # FastAPI REST/WebSocket API, Argon2 + RBAC auth, ORM, services
    web/                  # Next.js 15 App Router SOC UI (17 operational routes)
  services/
    ingestion/            # Multi-format normalizer (JSON, Syslog, CEF, Zeek, Suricata) & Kafka bridge
    detection/            # Versioned rule engine & multi-factor explainable risk scorer
    ai-investigation/     # Evidence-grounded RAG copilot with prompt-injection defense & deterministic fallback
    ml-training/          # Celery async worker & training jobs
  packages/
    shared-schemas/       # Canonical cross-service contracts
  ml/
    datasets/             # Clearly labeled synthetic telemetry generator + research adapters (CIC-IDS2017, UNSW-NB15, TON_IoT)
    features/             # 9-feature extractor & DNS Shannon entropy
    training/             # Isolation Forest, XGBoost + SHAP, PyTorch sequence [Experimental], MLflow runner
    evaluation/           # PSI / KS-test data drift monitor & held-out metrics
  migrations/             # Alembic PostgreSQL + SQLite-portable DDL (0001_initial)
  infrastructure/         # Dockerfiles, Nginx proxy, Prometheus, Grafana, OTEL, backup/restore scripts
  tests/                  # Unit, integration, security, and Playwright E2E tests
  docs/                   # Full technical documentation
```

## Quick Start (Docker Compose)

```bash
cp .env.example .env
# Edit .env and replace all CHANGE_ME secrets before any non-local deployment
docker compose up --build -d
docker compose ps
docker compose logs -f api web
```

Seed synthetic demo data inside the running stack:

```bash
docker compose exec api python infrastructure/scripts/seed_db.py
```

## Local Development Without Docker

See [docs/Deployment.md](docs/Deployment.md) for local Python 3.12+ / Node 20+ startup and test commands.
