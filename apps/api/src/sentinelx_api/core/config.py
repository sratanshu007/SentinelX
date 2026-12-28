from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    sentinelx_env: Literal["development", "staging", "production", "test"] = "development"
    sentinelx_log_level: str = "INFO"
    sentinelx_log_format: Literal["json", "text"] = "json"
    sentinelx_api_docs_enabled: bool = True
    sentinelx_demo_mode: bool = True

    database_url: str = "sqlite+aiosqlite:///./sentinelx_dev.db"
    sync_database_url: str = "sqlite:///./sentinelx_dev.db"

    redis_url: str = "redis://localhost:6379/0"
    celery_broker_url: str = "redis://localhost:6379/1"
    celery_result_backend: str = "redis://localhost:6379/2"

    kafka_enabled: bool = False
    kafka_bootstrap_servers: str = "redpanda:9092"
    kafka_events_topic: str = "sentinelx.security.events"
    kafka_dlq_topic: str = "sentinelx.security.dlq"

    s3_enabled: bool = False
    s3_endpoint_url: str = "http://minio:9000"
    s3_access_key: str = ""
    s3_secret_key: str = ""
    s3_bucket_evidence: str = "sentinelx-evidence"
    s3_bucket_reports: str = "sentinelx-reports"

    opensearch_enabled: bool = False
    opensearch_url: str = "http://opensearch:9200"
    opensearch_index_prefix: str = "sentinelx-events"

    jwt_secret_key: str = "dev-only-insecure-key-replace-before-production-64-chars-minimum!!"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 20
    refresh_token_expire_days: int = 7
    cookie_secure: bool = False
    cookie_samesite: Literal["lax", "strict", "none"] = "lax"
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"
    auth_max_failed_attempts: int = 5
    auth_lockout_minutes: int = 15
    ingest_hmac_secret: str = ""

    llm_provider: Literal["deterministic", "openai", "anthropic", "ollama"] = "deterministic"
    openai_api_key: str = ""
    anthropic_api_key: str = ""
    ollama_base_url: str = "http://localhost:11434"
    llm_model: str = "gpt-4o-mini"

    abuseipdb_api_key: str = ""
    virustotal_api_key: str = ""
    alienvault_otx_api_key: str = ""
    misp_url: str = ""
    misp_api_key: str = ""
    taxii_server_url: str = ""

    mlflow_tracking_uri: str = "./mlruns"
    ml_models_dir: str = "./ml/models"
    reports_dir: str = "./ml/models/reports"

    otel_exporter_otlp_endpoint: str = ""
    sentry_dsn: str = ""
    prometheus_enabled: bool = True

    @field_validator("cors_origins")
    @classmethod
    def normalize_cors(cls, v: str) -> str:
        return v.strip()

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    def validate_production_safety(self) -> None:
        if self.sentinelx_env == "production":
            if "CHANGE_ME" in self.jwt_secret_key or "dev-only" in self.jwt_secret_key or len(self.jwt_secret_key) < 48:
                raise RuntimeError("Production security check failed: strong JWT_SECRET_KEY (>= 48 chars) is required.")
            if self.sentinelx_api_docs_enabled:
                raise RuntimeError("Production security check failed: disable SENTINELX_API_DOCS_ENABLED in production.")
            if not self.cookie_secure:
                raise RuntimeError("Production security check failed: COOKIE_SECURE must be true in production.")


@lru_cache
def get_settings() -> Settings:
    return Settings()
