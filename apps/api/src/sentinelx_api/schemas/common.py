from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

EpistemicLevel = Literal["observed_fact", "ml_prediction", "ai_hypothesis", "analyst_conclusion"]
SeverityLevel = Literal["critical", "high", "medium", "low", "informational"]
IncidentStatus = Literal["new", "triaged", "investigating", "containment_recommended", "resolved", "closed"]
EventSource = Literal["json_log", "syslog", "firewall", "dns", "zeek", "suricata", "endpoint_telemetry"]


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=255)


class PasswordResetRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)


class PasswordResetConfirm(BaseModel):
    token: str = Field(min_length=10, max_length=255)
    new_password: str = Field(min_length=10, max_length=255)


class UserPublic(BaseModel):
    id: str
    organization_id: str
    organization_name: str
    email: str
    full_name: str
    role: str
    permissions: list[str]
    is_active: bool
    mfa_enabled: bool
    last_login_at: datetime | None = None


class AuthTokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    csrf_token: str
    token_type: str = "bearer"
    user: UserPublic


class EventIngestRequest(BaseModel):
    source: EventSource = "json_log"
    event_type: str = Field(min_length=2, max_length=120)
    event_timestamp: datetime | None = None
    idempotency_key: str | None = Field(default=None, max_length=128)
    source_ip: str | None = Field(default=None, max_length=64)
    destination_ip: str | None = Field(default=None, max_length=64)
    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = Field(default=None, max_length=24)
    asset_name: str | None = Field(default=None, max_length=160)
    username: str | None = Field(default=None, max_length=128)
    severity: SeverityLevel = "informational"
    confidence: float = Field(default=0.85, ge=0.0, le=1.0)
    geo_country: str | None = Field(default=None, max_length=8)
    geo_city: str | None = Field(default=None, max_length=80)
    bytes_in: int = Field(default=0, ge=0)
    bytes_out: int = Field(default=0, ge=0)
    is_synthetic: bool = False
    payload: dict[str, Any] = Field(default_factory=dict)
    raw_log: str | None = Field(default=None, max_length=4000)


class BatchIngestRequest(BaseModel):
    format: Literal["json", "syslog", "cef", "zeek", "suricata"] = "json"
    raw_lines: list[str] | None = None
    events: list[EventIngestRequest] | None = None


class DetectionRuleCreate(BaseModel):
    rule_key: str = Field(min_length=2, max_length=80)
    name: str = Field(min_length=2, max_length=160)
    description: str = ""
    category: str = Field(min_length=2, max_length=64)
    severity: SeverityLevel = "medium"
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)
    enabled: bool = True
    condition_json: dict[str, Any] = Field(default_factory=dict)
    mitre_tactic: str | None = None


class DetectionRuleUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    severity: SeverityLevel | None = None
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    enabled: bool | None = None
    condition_json: dict[str, Any] | None = None


class RiskWeightsUpdate(BaseModel):
    event_severity: float = Field(0.22, ge=0.0, le=1.0)
    ml_anomaly_score: float = Field(0.20, ge=0.0, le=1.0)
    rule_confidence: float = Field(0.18, ge=0.0, le=1.0)
    asset_criticality: float = Field(0.16, ge=0.0, le=1.0)
    threat_intel_match: float = Field(0.14, ge=0.0, le=1.0)
    event_frequency: float = Field(0.05, ge=0.0, le=1.0)
    evidence_quality: float = Field(0.05, ge=0.0, le=1.0)


class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=220)
    description: str = ""
    severity: SeverityLevel = "medium"
    primary_asset_id: str | None = None
    event_ids: list[str] = Field(default_factory=list)


class IncidentUpdate(BaseModel):
    status: IncidentStatus | None = None
    severity: SeverityLevel | None = None
    investigation_notes: str | None = None
    resolution_summary: str | None = None
    analyst_conclusion: str | None = None


class IncidentCommentCreate(BaseModel):
    body: str = Field(min_length=1, max_length=4000)


class IncidentAssignRequest(BaseModel):
    assigned_to_id: str | None = None


class IncidentEvidenceCreate(BaseModel):
    title: str = Field(min_length=2, max_length=180)
    evidence_type: str = "log_excerpt"
    reference_uri: str = ""
    sha256: str | None = None
    metadata_json: dict[str, Any] = Field(default_factory=dict)


class InvestigationCreate(BaseModel):
    incident_id: str


class InvestigationAskRequest(BaseModel):
    question: str = Field(min_length=2, max_length=2000)


class IndicatorCreate(BaseModel):
    indicator: str = Field(min_length=2, max_length=255)
    ioc_type: Literal["ipv4", "ipv6", "domain", "url", "file_hash", "hostname"]
    source_name: str = "manual"
    reputation: Literal["malicious", "suspicious", "benign", "unknown"] = "suspicious"
    confidence: float = Field(default=0.75, ge=0.0, le=1.0)
    analyst_notes: str = ""


class ThreatSourceCreate(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    provider_type: Literal["abuseipdb", "virustotal", "alienvault_otx", "misp", "stix_taxii", "manual"]
    enabled: bool = False
    rate_limit_per_min: int = Field(default=30, ge=1, le=1000)


class AssetCreate(BaseModel):
    hostname: str = Field(min_length=2, max_length=160)
    ip_address: str = Field(min_length=2, max_length=64)
    operating_system: str = "Linux"
    asset_type: str = "server"
    business_owner: str = "Platform Security"
    environment: str = "production"
    criticality: Literal["critical", "high", "medium", "low"] = "high"
    tags_json: dict[str, Any] = Field(default_factory=dict)


class AssetUpdate(BaseModel):
    monitoring_status: str | None = None
    criticality: Literal["critical", "high", "medium", "low"] | None = None
    business_owner: str | None = None


class MLTrainingRequest(BaseModel):
    algorithm: Literal["isolation_forest", "xgboost", "pytorch_sequence"] = "xgboost"
    dataset_name: str = "synthetic_soc_telemetry_v1"
    sample_count: int = Field(default=600, ge=100, le=5000)
    hyperparameters: dict[str, Any] = Field(default_factory=dict)


class MLPredictRequest(BaseModel):
    event_id: str | None = None
    algorithm: Literal["isolation_forest", "xgboost", "pytorch_sequence"] = "xgboost"
    features: dict[str, float] = Field(default_factory=dict)


class PlaybookExecuteRequest(BaseModel):
    incident_id: str | None = None
    dry_run: bool = True
    justification: str = ""


class ApprovalDecisionRequest(BaseModel):
    decision: Literal["approved", "rejected"]
    justification: str = ""


class ReportGenerateRequest(BaseModel):
    report_type: Literal["daily_soc", "weekly_threat", "incident", "asset_risk", "model_performance", "soc_kpi"]
    export_format: Literal["pdf", "csv"] = "pdf"
    incident_id: str | None = None
    days: int = Field(default=7, ge=1, le=90)
    schedule_cron: str | None = None


class UserCreateRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    full_name: str = Field(min_length=2, max_length=160)
    password: str = Field(min_length=10, max_length=255)
    role_name: Literal["super_admin", "org_admin", "soc_manager", "security_analyst", "readonly_auditor"]


class UserUpdateRequest(BaseModel):
    role_name: Literal["super_admin", "org_admin", "soc_manager", "security_analyst", "readonly_auditor"] | None = None
    is_active: bool | None = None
    mfa_enabled: bool | None = None
    unlock_account: bool = False


class IntegrationUpdateRequest(BaseModel):
    enabled: bool | None = None
    config_json: dict[str, Any] | None = None


class SettingsUpdateRequest(BaseModel):
    retention_days: int | None = Field(default=None, ge=7, le=3650)
    demo_mode: bool | None = None
    llm_provider: Literal["deterministic", "openai", "anthropic", "ollama"] | None = None
