"""Initial SentinelX PostgreSQL & portable schema (29 core tables + DLQ + reports)

Revision ID: 0001_initial
Revises:
Create Date: 2026-12-28 08:00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

from sentinelx_api.db.base import JSONDict, UUIDStr

revision: str = "0001_initial"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _timestamps() -> list[sa.Column]:
    return [
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    ]


def upgrade() -> None:
    op.create_table(
        "organizations",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("name", sa.String(160), nullable=False),
        sa.Column("slug", sa.String(80), nullable=False, unique=True),
        sa.Column("tier", sa.String(40), nullable=False, server_default="enterprise"),
        sa.Column("retention_days", sa.Integer(), nullable=False, server_default="90"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("settings_json", JSONDict(), nullable=False),
        *_timestamps(),
    )
    op.create_table(
        "roles",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("name", sa.String(64), nullable=False, unique=True),
        sa.Column("description", sa.String(255), nullable=False, server_default=""),
        sa.Column("is_system", sa.Boolean(), nullable=False, server_default=sa.true()),
        *_timestamps(),
    )
    op.create_table(
        "permissions",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("code", sa.String(100), nullable=False, unique=True),
        sa.Column("description", sa.String(255), nullable=False, server_default=""),
        *_timestamps(),
    )
    op.create_table(
        "role_permissions",
        sa.Column("role_id", UUIDStr(), sa.ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("permission_id", UUIDStr(), sa.ForeignKey("permissions.id", ondelete="CASCADE"), primary_key=True),
    )
    op.create_table(
        "users",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("organization_id", UUIDStr(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("role_id", UUIDStr(), sa.ForeignKey("roles.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("email", sa.String(255), nullable=False),
        sa.Column("full_name", sa.String(160), nullable=False),
        sa.Column("password_hash", sa.String(255), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("mfa_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("mfa_secret_ref", sa.String(128), nullable=True),
        sa.Column("failed_login_attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reset_token_hash", sa.String(128), nullable=True),
        sa.Column("reset_token_expires_at", sa.DateTime(timezone=True), nullable=True),
        *_timestamps(),
        sa.UniqueConstraint("organization_id", "email", name="uq_users_org_email"),
    )
    op.create_index("ix_users_org_active", "users", ["organization_id", "is_active"])
    op.create_index("ix_users_email", "users", ["email"])

    op.create_table(
        "user_sessions",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("organization_id", UUIDStr(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("user_id", UUIDStr(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("refresh_token_jti", sa.String(64), nullable=False, unique=True),
        sa.Column("ip_address", sa.String(64), nullable=True),
        sa.Column("user_agent", sa.String(255), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        *_timestamps(),
    )
    op.create_index("ix_user_sessions_user_revoked", "user_sessions", ["user_id", "revoked_at"])

    op.create_table(
        "assets",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("organization_id", UUIDStr(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("hostname", sa.String(160), nullable=False),
        sa.Column("ip_address", sa.String(64), nullable=False),
        sa.Column("operating_system", sa.String(120), nullable=False, server_default="Linux"),
        sa.Column("asset_type", sa.String(64), nullable=False, server_default="server"),
        sa.Column("business_owner", sa.String(120), nullable=False, server_default="Platform Security"),
        sa.Column("environment", sa.String(40), nullable=False, server_default="production"),
        sa.Column("criticality", sa.String(32), nullable=False, server_default="high"),
        sa.Column("monitoring_status", sa.String(32), nullable=False, server_default="active"),
        sa.Column("risk_score", sa.Float(), nullable=False, server_default="15.0"),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("tags_json", JSONDict(), nullable=False),
        sa.Column("is_synthetic", sa.Boolean(), nullable=False, server_default=sa.false()),
        *_timestamps(),
        sa.UniqueConstraint("organization_id", "hostname", name="uq_assets_org_hostname"),
    )
    op.create_index("ix_assets_org_risk", "assets", ["organization_id", "risk_score"])

    op.create_table(
        "security_events",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("organization_id", UUIDStr(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("asset_id", UUIDStr(), sa.ForeignKey("assets.id", ondelete="SET NULL"), nullable=True),
        sa.Column("idempotency_key", sa.String(128), nullable=False),
        sa.Column("event_timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source", sa.String(64), nullable=False),
        sa.Column("event_type", sa.String(120), nullable=False),
        sa.Column("source_ip", sa.String(64), nullable=True),
        sa.Column("destination_ip", sa.String(64), nullable=True),
        sa.Column("source_port", sa.Integer(), nullable=True),
        sa.Column("destination_port", sa.Integer(), nullable=True),
        sa.Column("protocol", sa.String(24), nullable=True),
        sa.Column("asset_name", sa.String(160), nullable=True),
        sa.Column("username", sa.String(128), nullable=True),
        sa.Column("severity", sa.String(24), nullable=False, server_default="informational"),
        sa.Column("detection_method", sa.String(64), nullable=False, server_default="ingestion"),
        sa.Column("confidence", sa.Float(), nullable=False, server_default="0.85"),
        sa.Column("status", sa.String(32), nullable=False, server_default="ingested"),
        sa.Column("epistemic_level", sa.String(32), nullable=False, server_default="observed_fact"),
        sa.Column("geo_country", sa.String(8), nullable=True),
        sa.Column("geo_city", sa.String(80), nullable=True),
        sa.Column("bytes_in", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("bytes_out", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("is_synthetic", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("normalized_payload", JSONDict(), nullable=False),
        sa.Column("raw_excerpt", sa.Text(), nullable=False, server_default=""),
        *_timestamps(),
        sa.UniqueConstraint("organization_id", "idempotency_key", name="uq_security_events_org_idem"),
    )
    op.create_index("ix_security_events_org_ts", "security_events", ["organization_id", "event_timestamp"])
    op.create_index("ix_security_events_org_sev", "security_events", ["organization_id", "severity"])
    op.create_index("ix_security_events_src_dst", "security_events", ["source_ip", "destination_ip"])

    op.create_table(
        "dead_letter_events",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("organization_id", UUIDStr(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("source", sa.String(64), nullable=False, server_default="unknown"),
        sa.Column("error_reason", sa.String(500), nullable=False),
        sa.Column("raw_payload", sa.Text(), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="failed"),
        *_timestamps(),
    )

    op.create_table(
        "detection_rules",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("organization_id", UUIDStr(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("rule_key", sa.String(80), nullable=False),
        sa.Column("name", sa.String(160), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("category", sa.String(64), nullable=False),
        sa.Column("severity", sa.String(24), nullable=False, server_default="medium"),
        sa.Column("confidence", sa.Float(), nullable=False, server_default="0.8"),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("condition_json", JSONDict(), nullable=False),
        sa.Column("mitre_tactic", sa.String(64), nullable=True),
        *_timestamps(),
        sa.UniqueConstraint("organization_id", "rule_key", "version", name="uq_detection_rules_key_ver"),
    )

    op.create_table(
        "detections",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("organization_id", UUIDStr(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("event_id", UUIDStr(), sa.ForeignKey("security_events.id", ondelete="CASCADE"), nullable=False),
        sa.Column("rule_id", UUIDStr(), sa.ForeignKey("detection_rules.id", ondelete="SET NULL"), nullable=True),
        sa.Column("source_type", sa.String(32), nullable=False, server_default="rule"),
        sa.Column("epistemic_level", sa.String(32), nullable=False, server_default="ml_prediction"),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("severity", sa.String(24), nullable=False, server_default="medium"),
        sa.Column("confidence", sa.Float(), nullable=False, server_default="0.75"),
        sa.Column("risk_score", sa.Float(), nullable=False, server_default="50.0"),
        sa.Column("risk_category", sa.String(32), nullable=False, server_default="medium"),
        sa.Column("scoring_version", sa.String(32), nullable=False, server_default="risk-v1.0"),
        sa.Column("explanation_json", JSONDict(), nullable=False),
        *_timestamps(),
    )
    op.create_index("ix_detections_org_created", "detections", ["organization_id", "created_at"])

    op.create_table(
        "incidents",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("organization_id", UUIDStr(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("title", sa.String(220), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("severity", sa.String(24), nullable=False, server_default="medium"),
        sa.Column("status", sa.String(40), nullable=False, server_default="new"),
        sa.Column("risk_score", sa.Float(), nullable=False, server_default="50.0"),
        sa.Column("confidence", sa.Float(), nullable=False, server_default="0.75"),
        sa.Column("epistemic_level", sa.String(32), nullable=False, server_default="ml_prediction"),
        sa.Column("detection_source", sa.String(64), nullable=False, server_default="correlation"),
        sa.Column("assigned_to_id", UUIDStr(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("primary_asset_id", UUIDStr(), sa.ForeignKey("assets.id", ondelete="SET NULL"), nullable=True),
        sa.Column("investigation_notes", sa.Text(), nullable=False, server_default=""),
        sa.Column("resolution_summary", sa.Text(), nullable=False, server_default=""),
        sa.Column("analyst_conclusion", sa.Text(), nullable=False, server_default=""),
        sa.Column("mttd_seconds", sa.Integer(), nullable=True),
        sa.Column("mttr_seconds", sa.Integer(), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("is_synthetic", sa.Boolean(), nullable=False, server_default=sa.false()),
        *_timestamps(),
    )
    op.create_index("ix_incidents_org_status_sev", "incidents", ["organization_id", "status", "severity"])

    op.create_table(
        "incident_events",
        sa.Column("incident_id", UUIDStr(), sa.ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("event_id", UUIDStr(), sa.ForeignKey("security_events.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("linked_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "incident_comments",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("organization_id", UUIDStr(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("incident_id", UUIDStr(), sa.ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False),
        sa.Column("author_id", UUIDStr(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("epistemic_level", sa.String(32), nullable=False, server_default="analyst_conclusion"),
        *_timestamps(),
    )
    op.create_table(
        "incident_evidence",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("organization_id", UUIDStr(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("incident_id", UUIDStr(), sa.ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False),
        sa.Column("added_by_id", UUIDStr(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("title", sa.String(180), nullable=False),
        sa.Column("evidence_type", sa.String(48), nullable=False, server_default="log_excerpt"),
        sa.Column("reference_uri", sa.String(255), nullable=False, server_default=""),
        sa.Column("sha256", sa.String(64), nullable=True),
        sa.Column("epistemic_level", sa.String(32), nullable=False, server_default="observed_fact"),
        sa.Column("metadata_json", JSONDict(), nullable=False),
        *_timestamps(),
    )
    op.create_table(
        "attack_graph_nodes",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("organization_id", UUIDStr(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("incident_id", UUIDStr(), sa.ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False),
        sa.Column("node_key", sa.String(180), nullable=False),
        sa.Column("node_type", sa.String(48), nullable=False),
        sa.Column("label", sa.String(180), nullable=False),
        sa.Column("severity", sa.String(24), nullable=False, server_default="informational"),
        sa.Column("epistemic_level", sa.String(32), nullable=False, server_default="observed_fact"),
        sa.Column("evidence_ref", sa.String(128), nullable=True),
        sa.Column("metadata_json", JSONDict(), nullable=False),
        *_timestamps(),
        sa.UniqueConstraint("organization_id", "incident_id", "node_key", name="uq_graph_node_inc_key"),
    )
    op.create_table(
        "attack_graph_edges",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("organization_id", UUIDStr(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("incident_id", UUIDStr(), sa.ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False),
        sa.Column("source_node_id", UUIDStr(), sa.ForeignKey("attack_graph_nodes.id", ondelete="CASCADE"), nullable=False),
        sa.Column("target_node_id", UUIDStr(), sa.ForeignKey("attack_graph_nodes.id", ondelete="CASCADE"), nullable=False),
        sa.Column("relationship_type", sa.String(64), nullable=False),
        sa.Column("event_id", UUIDStr(), sa.ForeignKey("security_events.id", ondelete="SET NULL"), nullable=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False, server_default="1.0"),
        sa.Column("epistemic_level", sa.String(32), nullable=False, server_default="observed_fact"),
        *_timestamps(),
    )
    op.create_table(
        "threat_sources",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("organization_id", UUIDStr(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("provider_type", sa.String(48), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("configured", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("rate_limit_per_min", sa.Integer(), nullable=False, server_default="30"),
        sa.Column("last_synced_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("config_json", JSONDict(), nullable=False),
        *_timestamps(),
        sa.UniqueConstraint("organization_id", "name", name="uq_threat_sources_org_name"),
    )
    op.create_table(
        "threat_indicators",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("organization_id", UUIDStr(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("source_id", UUIDStr(), sa.ForeignKey("threat_sources.id", ondelete="SET NULL"), nullable=True),
        sa.Column("indicator", sa.String(255), nullable=False),
        sa.Column("ioc_type", sa.String(32), nullable=False),
        sa.Column("source_name", sa.String(80), nullable=False, server_default="manual"),
        sa.Column("reputation", sa.String(32), nullable=False, server_default="suspicious"),
        sa.Column("confidence", sa.Float(), nullable=False, server_default="0.7"),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("analyst_notes", sa.Text(), nullable=False, server_default=""),
        *_timestamps(),
        sa.UniqueConstraint("organization_id", "ioc_type", "indicator", name="uq_threat_ind_org_type_val"),
    )
    op.create_table(
        "ml_models",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("organization_id", UUIDStr(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("model_key", sa.String(80), nullable=False),
        sa.Column("name", sa.String(160), nullable=False),
        sa.Column("algorithm", sa.String(64), nullable=False),
        sa.Column("task_type", sa.String(48), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="staging"),
        sa.Column("is_experimental", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("feature_schema_json", JSONDict(), nullable=False),
        *_timestamps(),
        sa.UniqueConstraint("organization_id", "model_key", name="uq_ml_models_org_key"),
    )
    op.create_table(
        "ml_model_versions",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("model_id", UUIDStr(), sa.ForeignKey("ml_models.id", ondelete="CASCADE"), nullable=False),
        sa.Column("version", sa.String(40), nullable=False),
        sa.Column("mlflow_run_id", sa.String(80), nullable=True),
        sa.Column("artifact_path", sa.String(255), nullable=False, server_default=""),
        sa.Column("stage", sa.String(32), nullable=False, server_default="staging"),
        sa.Column("approved_by_id", UUIDStr(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("metrics_json", JSONDict(), nullable=False),
        sa.Column("drift_json", JSONDict(), nullable=False),
        *_timestamps(),
        sa.UniqueConstraint("model_id", "version", name="uq_ml_model_ver_pair"),
    )
    op.create_table(
        "ml_training_runs",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("organization_id", UUIDStr(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("model_id", UUIDStr(), sa.ForeignKey("ml_models.id", ondelete="CASCADE"), nullable=False),
        sa.Column("triggered_by_id", UUIDStr(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("dataset_name", sa.String(120), nullable=False),
        sa.Column("dataset_rows", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("hyperparameters_json", JSONDict(), nullable=False),
        sa.Column("metrics_json", JSONDict(), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="completed"),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        *_timestamps(),
    )
    op.create_table(
        "ml_predictions",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("organization_id", UUIDStr(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("event_id", UUIDStr(), sa.ForeignKey("security_events.id", ondelete="SET NULL"), nullable=True),
        sa.Column("model_version_id", UUIDStr(), sa.ForeignKey("ml_model_versions.id", ondelete="SET NULL"), nullable=True),
        sa.Column("prediction_label", sa.String(64), nullable=False),
        sa.Column("anomaly_score", sa.Float(), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("latency_ms", sa.Float(), nullable=False, server_default="1.0"),
        sa.Column("epistemic_level", sa.String(32), nullable=False, server_default="ml_prediction"),
        sa.Column("explanation_json", JSONDict(), nullable=False),
        *_timestamps(),
    )
    op.create_table(
        "ai_investigations",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("organization_id", UUIDStr(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("incident_id", UUIDStr(), sa.ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False),
        sa.Column("created_by_id", UUIDStr(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("provider", sa.String(48), nullable=False, server_default="deterministic"),
        sa.Column("model_name", sa.String(80), nullable=False, server_default="sentinelx-rag-rules-v1"),
        sa.Column("prompt_version", sa.String(40), nullable=False, server_default="inv-prompt-v1.0"),
        sa.Column("epistemic_level", sa.String(32), nullable=False, server_default="ai_hypothesis"),
        sa.Column("summary_text", sa.Text(), nullable=False, server_default=""),
        sa.Column("hypothesis_text", sa.Text(), nullable=False, server_default=""),
        sa.Column("missing_evidence_json", JSONDict(), nullable=False),
        sa.Column("checklist_json", JSONDict(), nullable=False),
        sa.Column("recommended_actions_json", JSONDict(), nullable=False),
        sa.Column("messages_json", JSONDict(), nullable=False),
        sa.Column("metadata_json", JSONDict(), nullable=False),
        *_timestamps(),
    )
    op.create_table(
        "ai_evidence_references",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("investigation_id", UUIDStr(), sa.ForeignKey("ai_investigations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("evidence_code", sa.String(48), nullable=False),
        sa.Column("source_table", sa.String(64), nullable=False),
        sa.Column("source_id", sa.String(64), nullable=False),
        sa.Column("excerpt", sa.Text(), nullable=False),
        sa.Column("epistemic_level", sa.String(32), nullable=False, server_default="observed_fact"),
        *_timestamps(),
    )
    op.create_table(
        "playbooks",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("organization_id", UUIDStr(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("playbook_key", sa.String(80), nullable=False),
        sa.Column("name", sa.String(160), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("requires_approval", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("is_destructive", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("dry_run_default", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("steps_json", JSONDict(), nullable=False),
        sa.Column("rollback_instructions", sa.Text(), nullable=False, server_default=""),
        *_timestamps(),
        sa.UniqueConstraint("organization_id", "playbook_key", name="uq_playbooks_org_key"),
    )
    op.create_table(
        "playbook_executions",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("organization_id", UUIDStr(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("playbook_id", UUIDStr(), sa.ForeignKey("playbooks.id", ondelete="CASCADE"), nullable=False),
        sa.Column("incident_id", UUIDStr(), sa.ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True),
        sa.Column("requested_by_id", UUIDStr(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("dry_run", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("status", sa.String(32), nullable=False, server_default="pending_approval"),
        sa.Column("result_json", JSONDict(), nullable=False),
        *_timestamps(),
    )
    op.create_table(
        "approvals",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("organization_id", UUIDStr(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("execution_id", UUIDStr(), sa.ForeignKey("playbook_executions.id", ondelete="CASCADE"), nullable=False),
        sa.Column("requested_by_id", UUIDStr(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("decided_by_id", UUIDStr(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("decision", sa.String(24), nullable=False, server_default="pending"),
        sa.Column("justification", sa.Text(), nullable=False, server_default=""),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        *_timestamps(),
    )
    op.create_table(
        "integrations",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("organization_id", UUIDStr(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("integration_key", sa.String(64), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("category", sa.String(48), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="unconfigured"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("config_json", JSONDict(), nullable=False),
        *_timestamps(),
        sa.UniqueConstraint("organization_id", "integration_key", name="uq_integrations_org_key"),
    )
    op.create_table(
        "audit_logs",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("organization_id", UUIDStr(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("actor_user_id", UUIDStr(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("actor_email", sa.String(255), nullable=False, server_default="system"),
        sa.Column("action", sa.String(100), nullable=False),
        sa.Column("resource_type", sa.String(64), nullable=False),
        sa.Column("resource_id", sa.String(64), nullable=True),
        sa.Column("outcome", sa.String(24), nullable=False, server_default="success"),
        sa.Column("ip_address", sa.String(64), nullable=True),
        sa.Column("details_json", JSONDict(), nullable=False),
        *_timestamps(),
    )
    op.create_index("ix_audit_logs_org_created", "audit_logs", ["organization_id", "created_at"])

    op.create_table(
        "notifications",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("organization_id", UUIDStr(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("severity", sa.String(24), nullable=False, server_default="medium"),
        sa.Column("title", sa.String(180), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("link_path", sa.String(160), nullable=False, server_default="/overview"),
        sa.Column("is_read", sa.Boolean(), nullable=False, server_default=sa.false()),
        *_timestamps(),
    )
    op.create_index("ix_notifications_org_read", "notifications", ["organization_id", "is_read"])

    op.create_table(
        "reports",
        sa.Column("id", UUIDStr(), primary_key=True),
        sa.Column("organization_id", UUIDStr(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("generated_by_id", UUIDStr(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("report_type", sa.String(64), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("export_format", sa.String(16), nullable=False, server_default="pdf"),
        sa.Column("file_path", sa.String(255), nullable=False, server_default=""),
        sa.Column("schedule_cron", sa.String(64), nullable=True),
        sa.Column("summary_json", JSONDict(), nullable=False),
        *_timestamps(),
    )


def downgrade() -> None:
    for tbl in [
        "reports",
        "notifications",
        "audit_logs",
        "integrations",
        "approvals",
        "playbook_executions",
        "playbooks",
        "ai_evidence_references",
        "ai_investigations",
        "ml_predictions",
        "ml_training_runs",
        "ml_model_versions",
        "ml_models",
        "threat_indicators",
        "threat_sources",
        "attack_graph_edges",
        "attack_graph_nodes",
        "incident_evidence",
        "incident_comments",
        "incident_events",
        "incidents",
        "detections",
        "detection_rules",
        "dead_letter_events",
        "security_events",
        "assets",
        "user_sessions",
        "users",
        "role_permissions",
        "permissions",
        "roles",
        "organizations",
    ]:
        op.drop_table(tbl)
