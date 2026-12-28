from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from sentinelx_api.db.base import Base, JSONDict, TimestampMixin, UUIDStr, new_uuid, utcnow


class Organization(Base, TimestampMixin):
    __tablename__ = "organizations"

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    slug: Mapped[str] = mapped_column(String(80), unique=True, nullable=False)
    tier: Mapped[str] = mapped_column(String(40), default="enterprise", nullable=False)
    retention_days: Mapped[int] = mapped_column(Integer, default=90, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    settings_json: Mapped[dict[str, Any]] = mapped_column(JSONDict(), default=dict, nullable=False)


class Role(Base, TimestampMixin):
    __tablename__ = "roles"

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    is_system: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class Permission(Base, TimestampMixin):
    __tablename__ = "permissions"

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    code: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(String(255), default="", nullable=False)


class RolePermission(Base):
    __tablename__ = "role_permissions"
    __table_args__ = (UniqueConstraint("role_id", "permission_id", name="uq_role_permissions_pair"),)

    role_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True)
    permission_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("permissions.id", ondelete="CASCADE"), primary_key=True)


class User(Base, TimestampMixin):
    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("organization_id", "email", name="uq_users_org_email"),
        Index("ix_users_org_active", "organization_id", "is_active"),
    )

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    role_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("roles.id", ondelete="RESTRICT"), nullable=False)
    email: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(160), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    mfa_secret_ref: Mapped[str | None] = mapped_column(String(128), nullable=True)
    failed_login_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    reset_token_hash: Mapped[str | None] = mapped_column(String(128), nullable=True)
    reset_token_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    role: Mapped[Role] = relationship("Role", lazy="joined")
    organization: Mapped[Organization] = relationship("Organization", lazy="joined")


class UserSession(Base, TimestampMixin):
    __tablename__ = "user_sessions"
    __table_args__ = (Index("ix_user_sessions_user_revoked", "user_id", "revoked_at"),)

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    refresh_token_jti: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(255), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Asset(Base, TimestampMixin):
    __tablename__ = "assets"
    __table_args__ = (
        UniqueConstraint("organization_id", "hostname", name="uq_assets_org_hostname"),
        Index("ix_assets_org_risk", "organization_id", "risk_score"),
    )

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    hostname: Mapped[str] = mapped_column(String(160), nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    operating_system: Mapped[str] = mapped_column(String(120), default="Linux", nullable=False)
    asset_type: Mapped[str] = mapped_column(String(64), default="server", nullable=False)
    business_owner: Mapped[str] = mapped_column(String(120), default="Platform Security", nullable=False)
    environment: Mapped[str] = mapped_column(String(40), default="production", nullable=False)
    criticality: Mapped[str] = mapped_column(String(32), default="high", nullable=False)
    monitoring_status: Mapped[str] = mapped_column(String(32), default="active", nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=15.0, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    tags_json: Mapped[dict[str, Any]] = mapped_column(JSONDict(), default=dict, nullable=False)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class SecurityEvent(Base, TimestampMixin):
    __tablename__ = "security_events"
    __table_args__ = (
        UniqueConstraint("organization_id", "idempotency_key", name="uq_security_events_org_idem"),
        Index("ix_security_events_org_ts", "organization_id", "event_timestamp"),
        Index("ix_security_events_org_sev", "organization_id", "severity"),
        Index("ix_security_events_src_dst", "source_ip", "destination_ip"),
    )

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_id: Mapped[str | None] = mapped_column(UUIDStr(), ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False)
    event_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    source: Mapped[str] = mapped_column(String(64), nullable=False)
    event_type: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    destination_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    destination_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(24), nullable=True)
    asset_name: Mapped[str | None] = mapped_column(String(160), nullable=True)
    username: Mapped[str | None] = mapped_column(String(128), nullable=True)
    severity: Mapped[str] = mapped_column(String(24), default="informational", nullable=False)
    detection_method: Mapped[str] = mapped_column(String(64), default="ingestion", nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.85, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="ingested", nullable=False)
    epistemic_level: Mapped[str] = mapped_column(String(32), default="observed_fact", nullable=False)
    geo_country: Mapped[str | None] = mapped_column(String(8), nullable=True)
    geo_city: Mapped[str | None] = mapped_column(String(80), nullable=True)
    bytes_in: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    bytes_out: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    normalized_payload: Mapped[dict[str, Any]] = mapped_column(JSONDict(), default=dict, nullable=False)
    raw_excerpt: Mapped[str] = mapped_column(Text, default="", nullable=False)


class DeadLetterEvent(Base, TimestampMixin):
    __tablename__ = "dead_letter_events"

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(64), default="unknown", nullable=False)
    error_reason: Mapped[str] = mapped_column(String(500), nullable=False)
    raw_payload: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="failed", nullable=False)


class DetectionRule(Base, TimestampMixin):
    __tablename__ = "detection_rules"
    __table_args__ = (UniqueConstraint("organization_id", "rule_key", "version", name="uq_detection_rules_key_ver"),)

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    rule_key: Mapped[str] = mapped_column(String(80), nullable=False)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), default="medium", nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.8, nullable=False)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    condition_json: Mapped[dict[str, Any]] = mapped_column(JSONDict(), default=dict, nullable=False)
    mitre_tactic: Mapped[str | None] = mapped_column(String(64), nullable=True)


class Detection(Base, TimestampMixin):
    __tablename__ = "detections"
    __table_args__ = (Index("ix_detections_org_created", "organization_id", "created_at"),)

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    event_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("security_events.id", ondelete="CASCADE"), nullable=False, index=True)
    rule_id: Mapped[str | None] = mapped_column(UUIDStr(), ForeignKey("detection_rules.id", ondelete="SET NULL"), nullable=True)
    source_type: Mapped[str] = mapped_column(String(32), default="rule", nullable=False)  # rule | ml_anomaly | ml_supervised | sequence
    epistemic_level: Mapped[str] = mapped_column(String(32), default="ml_prediction", nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), default="medium", nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.75, nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=50.0, nullable=False)
    risk_category: Mapped[str] = mapped_column(String(32), default="medium", nullable=False)
    scoring_version: Mapped[str] = mapped_column(String(32), default="risk-v1.0", nullable=False)
    explanation_json: Mapped[dict[str, Any]] = mapped_column(JSONDict(), default=dict, nullable=False)


class Incident(Base, TimestampMixin):
    __tablename__ = "incidents"
    __table_args__ = (Index("ix_incidents_org_status_sev", "organization_id", "status", "severity"),)

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(220), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    severity: Mapped[str] = mapped_column(String(24), default="medium", nullable=False)
    status: Mapped[str] = mapped_column(String(40), default="new", nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=50.0, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.75, nullable=False)
    epistemic_level: Mapped[str] = mapped_column(String(32), default="ml_prediction", nullable=False)
    detection_source: Mapped[str] = mapped_column(String(64), default="correlation", nullable=False)
    assigned_to_id: Mapped[str | None] = mapped_column(UUIDStr(), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    primary_asset_id: Mapped[str | None] = mapped_column(UUIDStr(), ForeignKey("assets.id", ondelete="SET NULL"), nullable=True)
    investigation_notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    resolution_summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    analyst_conclusion: Mapped[str] = mapped_column(Text, default="", nullable=False)
    mttd_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    mttr_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class IncidentEvent(Base):
    __tablename__ = "incident_events"
    __table_args__ = (UniqueConstraint("incident_id", "event_id", name="uq_incident_events_pair"),)

    incident_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True)
    event_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("security_events.id", ondelete="CASCADE"), primary_key=True)
    linked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class IncidentComment(Base, TimestampMixin):
    __tablename__ = "incident_comments"

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    incident_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    author_id: Mapped[str | None] = mapped_column(UUIDStr(), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    epistemic_level: Mapped[str] = mapped_column(String(32), default="analyst_conclusion", nullable=False)


class IncidentEvidence(Base, TimestampMixin):
    __tablename__ = "incident_evidence"

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    incident_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    added_by_id: Mapped[str | None] = mapped_column(UUIDStr(), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    title: Mapped[str] = mapped_column(String(180), nullable=False)
    evidence_type: Mapped[str] = mapped_column(String(48), default="log_excerpt", nullable=False)
    reference_uri: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    epistemic_level: Mapped[str] = mapped_column(String(32), default="observed_fact", nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSONDict(), default=dict, nullable=False)


class AttackGraphNode(Base, TimestampMixin):
    __tablename__ = "attack_graph_nodes"
    __table_args__ = (UniqueConstraint("organization_id", "incident_id", "node_key", name="uq_graph_node_inc_key"),)

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    incident_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    node_key: Mapped[str] = mapped_column(String(180), nullable=False)
    node_type: Mapped[str] = mapped_column(String(48), nullable=False)  # ip | host | endpoint | user | domain | process | incident | event
    label: Mapped[str] = mapped_column(String(180), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), default="informational", nullable=False)
    epistemic_level: Mapped[str] = mapped_column(String(32), default="observed_fact", nullable=False)
    evidence_ref: Mapped[str | None] = mapped_column(String(128), nullable=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSONDict(), default=dict, nullable=False)


class AttackGraphEdge(Base, TimestampMixin):
    __tablename__ = "attack_graph_edges"

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    incident_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    source_node_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("attack_graph_nodes.id", ondelete="CASCADE"), nullable=False)
    target_node_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("attack_graph_nodes.id", ondelete="CASCADE"), nullable=False)
    relationship_type: Mapped[str] = mapped_column(String(64), nullable=False)  # communicated_with | authenticated_to | resolved_domain | triggered_event | associated_with_incident | belongs_to_asset
    event_id: Mapped[str | None] = mapped_column(UUIDStr(), ForeignKey("security_events.id", ondelete="SET NULL"), nullable=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    epistemic_level: Mapped[str] = mapped_column(String(32), default="observed_fact", nullable=False)


class ThreatSource(Base, TimestampMixin):
    __tablename__ = "threat_sources"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_threat_sources_org_name"),)

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    provider_type: Mapped[str] = mapped_column(String(48), nullable=False)  # abuseipdb | virustotal | alienvault_otx | misp | stix_taxii | manual
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    configured: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    rate_limit_per_min: Mapped[int] = mapped_column(Integer, default=30, nullable=False)
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    config_json: Mapped[dict[str, Any]] = mapped_column(JSONDict(), default=dict, nullable=False)


class ThreatIndicator(Base, TimestampMixin):
    __tablename__ = "threat_indicators"
    __table_args__ = (UniqueConstraint("organization_id", "ioc_type", "indicator", name="uq_threat_ind_org_type_val"),)

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    source_id: Mapped[str | None] = mapped_column(UUIDStr(), ForeignKey("threat_sources.id", ondelete="SET NULL"), nullable=True)
    indicator: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    ioc_type: Mapped[str] = mapped_column(String(32), nullable=False)  # ipv4 | ipv6 | domain | url | file_hash | hostname
    source_name: Mapped[str] = mapped_column(String(80), default="manual", nullable=False)
    reputation: Mapped[str] = mapped_column(String(32), default="suspicious", nullable=False)  # malicious | suspicious | benign | unknown
    confidence: Mapped[float] = mapped_column(Float, default=0.7, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    analyst_notes: Mapped[str] = mapped_column(Text, default="", nullable=False)


class MLModel(Base, TimestampMixin):
    __tablename__ = "ml_models"
    __table_args__ = (UniqueConstraint("organization_id", "model_key", name="uq_ml_models_org_key"),)

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    model_key: Mapped[str] = mapped_column(String(80), nullable=False)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    algorithm: Mapped[str] = mapped_column(String(64), nullable=False)  # isolation_forest | xgboost | pytorch_sequence
    task_type: Mapped[str] = mapped_column(String(48), nullable=False)  # anomaly_detection | classification | sequence_experimental
    status: Mapped[str] = mapped_column(String(32), default="staging", nullable=False)  # staging | production | experimental | archived
    is_experimental: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    feature_schema_json: Mapped[dict[str, Any]] = mapped_column(JSONDict(), default=dict, nullable=False)


class MLModelVersion(Base, TimestampMixin):
    __tablename__ = "ml_model_versions"
    __table_args__ = (UniqueConstraint("model_id", "version", name="uq_ml_model_ver_pair"),)

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    model_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("ml_models.id", ondelete="CASCADE"), nullable=False, index=True)
    version: Mapped[str] = mapped_column(String(40), nullable=False)
    mlflow_run_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    artifact_path: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    stage: Mapped[str] = mapped_column(String(32), default="staging", nullable=False)  # staging | validated | production | archived
    approved_by_id: Mapped[str | None] = mapped_column(UUIDStr(), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    metrics_json: Mapped[dict[str, Any]] = mapped_column(JSONDict(), default=dict, nullable=False)
    drift_json: Mapped[dict[str, Any]] = mapped_column(JSONDict(), default=dict, nullable=False)


class MLTrainingRun(Base, TimestampMixin):
    __tablename__ = "ml_training_runs"

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    model_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("ml_models.id", ondelete="CASCADE"), nullable=False, index=True)
    triggered_by_id: Mapped[str | None] = mapped_column(UUIDStr(), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    dataset_name: Mapped[str] = mapped_column(String(120), nullable=False)
    dataset_rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    hyperparameters_json: Mapped[dict[str, Any]] = mapped_column(JSONDict(), default=dict, nullable=False)
    metrics_json: Mapped[dict[str, Any]] = mapped_column(JSONDict(), default=dict, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="completed", nullable=False)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class MLPrediction(Base, TimestampMixin):
    __tablename__ = "ml_predictions"

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    event_id: Mapped[str | None] = mapped_column(UUIDStr(), ForeignKey("security_events.id", ondelete="SET NULL"), nullable=True, index=True)
    model_version_id: Mapped[str | None] = mapped_column(UUIDStr(), ForeignKey("ml_model_versions.id", ondelete="SET NULL"), nullable=True)
    prediction_label: Mapped[str] = mapped_column(String(64), nullable=False)
    anomaly_score: Mapped[float] = mapped_column(Float, nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    latency_ms: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    epistemic_level: Mapped[str] = mapped_column(String(32), default="ml_prediction", nullable=False)
    explanation_json: Mapped[dict[str, Any]] = mapped_column(JSONDict(), default=dict, nullable=False)


class AIInvestigation(Base, TimestampMixin):
    __tablename__ = "ai_investigations"

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    incident_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    created_by_id: Mapped[str | None] = mapped_column(UUIDStr(), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    provider: Mapped[str] = mapped_column(String(48), default="deterministic", nullable=False)
    model_name: Mapped[str] = mapped_column(String(80), default="sentinelx-rag-rules-v1", nullable=False)
    prompt_version: Mapped[str] = mapped_column(String(40), default="inv-prompt-v1.0", nullable=False)
    epistemic_level: Mapped[str] = mapped_column(String(32), default="ai_hypothesis", nullable=False)
    summary_text: Mapped[str] = mapped_column(Text, default="", nullable=False)
    hypothesis_text: Mapped[str] = mapped_column(Text, default="", nullable=False)
    missing_evidence_json: Mapped[dict[str, Any]] = mapped_column(JSONDict(), default=dict, nullable=False)
    checklist_json: Mapped[dict[str, Any]] = mapped_column(JSONDict(), default=dict, nullable=False)
    recommended_actions_json: Mapped[dict[str, Any]] = mapped_column(JSONDict(), default=dict, nullable=False)
    messages_json: Mapped[dict[str, Any]] = mapped_column(JSONDict(), default=dict, nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSONDict(), default=dict, nullable=False)


class AIEvidenceReference(Base, TimestampMixin):
    __tablename__ = "ai_evidence_references"

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    investigation_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("ai_investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    evidence_code: Mapped[str] = mapped_column(String(48), nullable=False)  # e.g., EV-EVT-001
    source_table: Mapped[str] = mapped_column(String(64), nullable=False)
    source_id: Mapped[str] = mapped_column(String(64), nullable=False)
    excerpt: Mapped[str] = mapped_column(Text, nullable=False)
    epistemic_level: Mapped[str] = mapped_column(String(32), default="observed_fact", nullable=False)


class Playbook(Base, TimestampMixin):
    __tablename__ = "playbooks"
    __table_args__ = (UniqueConstraint("organization_id", "playbook_key", name="uq_playbooks_org_key"),)

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    playbook_key: Mapped[str] = mapped_column(String(80), nullable=False)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    requires_approval: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_destructive: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    dry_run_default: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    steps_json: Mapped[dict[str, Any]] = mapped_column(JSONDict(), default=dict, nullable=False)
    rollback_instructions: Mapped[str] = mapped_column(Text, default="", nullable=False)


class PlaybookExecution(Base, TimestampMixin):
    __tablename__ = "playbook_executions"

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    playbook_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("playbooks.id", ondelete="CASCADE"), nullable=False)
    incident_id: Mapped[str | None] = mapped_column(UUIDStr(), ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True)
    requested_by_id: Mapped[str | None] = mapped_column(UUIDStr(), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    dry_run: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="pending_approval", nullable=False)  # pending_approval | dry_run_completed | executed | rejected
    result_json: Mapped[dict[str, Any]] = mapped_column(JSONDict(), default=dict, nullable=False)


class Approval(Base, TimestampMixin):
    __tablename__ = "approvals"

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    execution_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("playbook_executions.id", ondelete="CASCADE"), nullable=False, index=True)
    requested_by_id: Mapped[str | None] = mapped_column(UUIDStr(), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    decided_by_id: Mapped[str | None] = mapped_column(UUIDStr(), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    decision: Mapped[str] = mapped_column(String(24), default="pending", nullable=False)  # pending | approved | rejected
    justification: Mapped[str] = mapped_column(Text, default="", nullable=False)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Integration(Base, TimestampMixin):
    __tablename__ = "integrations"
    __table_args__ = (UniqueConstraint("organization_id", "integration_key", name="uq_integrations_org_key"),)

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    integration_key: Mapped[str] = mapped_column(String(64), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    category: Mapped[str] = mapped_column(String(48), nullable=False)  # siem | threat_intel | messaging | telemetry | storage
    status: Mapped[str] = mapped_column(String(32), default="unconfigured", nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    config_json: Mapped[dict[str, Any]] = mapped_column(JSONDict(), default=dict, nullable=False)


class AuditLog(Base, TimestampMixin):
    __tablename__ = "audit_logs"
    __table_args__ = (Index("ix_audit_logs_org_created", "organization_id", "created_at"),)

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    actor_user_id: Mapped[str | None] = mapped_column(UUIDStr(), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    actor_email: Mapped[str] = mapped_column(String(255), default="system", nullable=False)
    action: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    outcome: Mapped[str] = mapped_column(String(24), default="success", nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    details_json: Mapped[dict[str, Any]] = mapped_column(JSONDict(), default=dict, nullable=False)


class Notification(Base, TimestampMixin):
    __tablename__ = "notifications"
    __table_args__ = (Index("ix_notifications_org_read", "organization_id", "is_read"),)

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(24), default="medium", nullable=False)
    title: Mapped[str] = mapped_column(String(180), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    link_path: Mapped[str] = mapped_column(String(160), default="/overview", nullable=False)
    is_read: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class ReportRecord(Base, TimestampMixin):
    __tablename__ = "reports"

    id: Mapped[str] = mapped_column(UUIDStr(), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(UUIDStr(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    generated_by_id: Mapped[str | None] = mapped_column(UUIDStr(), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    report_type: Mapped[str] = mapped_column(String(64), nullable=False)  # daily_soc | weekly_threat | incident | asset_risk | model_performance | soc_kpi
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    export_format: Mapped[str] = mapped_column(String(16), default="pdf", nullable=False)
    file_path: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    schedule_cron: Mapped[str | None] = mapped_column(String(64), nullable=True)
    summary_json: Mapped[dict[str, Any]] = mapped_column(JSONDict(), default=dict, nullable=False)
