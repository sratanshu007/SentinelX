# Database Design & Migrations

SentinelX uses PostgreSQL in production (`asyncpg` + `psycopg` via Alembic) with multi-tenant scoping (`organization_id`) across all domain tables.

## Core Tables Overview (`migrations/versions/0001_initial_sentinelx_schema.py`)

```mermaid
erDiagram
  organizations ||--o{ users : contains
  organizations ||--o{ assets : owns
  organizations ||--o{ security_events : ingests
  organizations ||--o{ incidents : tracks
  roles ||--o{ users : assigned_to
  roles ||--o{ role_permissions : grants
  permissions ||--o{ role_permissions : linked
  incidents ||--o{ incident_events : correlates
  security_events ||--o{ incident_events : appears_in
  incidents ||--o{ attack_graph_nodes : visualizes
  incidents ||--o{ ai_investigations : analyzed_by
  playbooks ||--o{ playbook_executions : spawns
  playbook_executions ||--o{ approvals : gated_by
```

- **Auth & RBAC:** `organizations`, `users`, `roles`, `permissions`, `role_permissions`, `user_sessions`.
- **Telemetry & Correlation:** `assets`, `security_events`, `dead_letter_events`, `detection_rules`, `detections`, `incidents`, `incident_events`, `incident_comments`, `incident_evidence`.
- **Graph & Intel:** `attack_graph_nodes`, `attack_graph_edges`, `threat_sources`, `threat_indicators`.
- **ML & AI:** `ml_models`, `ml_model_versions`, `ml_training_runs`, `ml_predictions`, `ai_investigations`, `ai_evidence_references`.
- **Governance:** `playbooks`, `playbook_executions`, `approvals`, `integrations`, `audit_logs`, `notifications`, `reports`.

## Running Migrations

```bash
alembic -c migrations/alembic.ini upgrade head
```

Automatic `Base.metadata.create_all()` is never executed in production API startup; production deployments run Alembic migrations first.
