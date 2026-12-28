# SentinelX Architecture

## High-Level System Architecture

```mermaid
flowchart LR
  Sources["Syslog / JSON / Firewall / Zeek / Suricata / Endpoint"] --> Ingest["Ingestion & Normalization Pipeline"]
  Ingest -->|Valid Events| Broker["Redpanda / Kafka (optional)"]
  Ingest -->|Malformed Records| DLQ["dead_letter_events (DB)"]
  Ingest --> Rules["Rule Detection Engine"]
  Ingest --> ML["ML Inference (Isolation Forest + XGBoost + SHAP)"]
  Rules --> Risk["Explainable Risk Scoring Engine"]
  ML --> Risk
  Risk --> DB[("PostgreSQL + MinIO S3")]
  Risk --> WS["WebSocket / SSE Live Stream"]
  DB --> Graph["Evidence-Backed Attack Graph"]
  DB --> RAG["AI Copilot RAG (Prompt-Injection Guarded)"]
  WS --> Web["Next.js 15 SOC Console (17 Routes)"]
  API["FastAPI /api/v1"] --> Prometheus["Prometheus / Grafana / OTEL"]
```

## Event Ingestion & Correlation Flow

```mermaid
sequenceDiagram
  participant Client as Telemetry Source
  participant API as FastAPI Ingest
  participant Norm as Normalizer & Sanitizer
  participant Det as Rules + ML + Risk Scorer
  participant DB as PostgreSQL
  participant WS as Org WebSocket Hub

  Client->>API: POST /api/v1/events/ingest
  API->>Norm: Validate, sanitize & compute idempotency key
  Norm->>DB: Deduplicate check
  DB-->>Det: Enrich Asset & IOC matches
  Det->>DB: Persist Detection, MLPrediction, Incident & Attack Graph
  API-->>WS: Broadcast org-scoped live event
```
