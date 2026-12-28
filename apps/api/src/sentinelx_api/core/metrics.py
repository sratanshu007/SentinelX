from __future__ import annotations

from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest
from starlette.responses import Response

from sentinelx_api.core.config import Settings
from sentinelx_api.core.logging import get_logger

log = get_logger("sentinelx.observability")

HTTP_REQUESTS = Counter(
    "sentinelx_http_requests_total",
    "Total HTTP API requests",
    ["method", "path", "status"],
)
HTTP_LATENCY = Histogram(
    "sentinelx_http_request_duration_seconds",
    "HTTP request latency in seconds",
    ["method", "path"],
)
INGESTED_EVENTS = Counter(
    "sentinelx_ingested_events_total",
    "Total ingested security events",
    ["source", "severity", "outcome"],
)
DETECTIONS_TRIGGERED = Counter(
    "sentinelx_detections_total",
    "Total detections triggered",
    ["source_type", "severity"],
)
ML_INFERENCE_LATENCY = Histogram(
    "sentinelx_ml_inference_duration_seconds",
    "ML inference latency in seconds",
    ["algorithm"],
)


def init_observability(settings: Settings) -> None:
    if settings.sentry_dsn:
        try:
            import sentry_sdk

            sentry_sdk.init(dsn=settings.sentry_dsn, environment=settings.sentinelx_env, traces_sample_rate=0.1)
            log.info("Sentry SDK initialized")
        except Exception as exc:
            log.warning(f"Sentry initialization skipped: {exc}")

    if settings.otel_exporter_otlp_endpoint:
        try:
            from opentelemetry import trace
            from opentelemetry.sdk.resources import Resource
            from opentelemetry.sdk.trace import TracerProvider

            provider = TracerProvider(resource=Resource.create({"service.name": "sentinelx-api"}))
            trace.set_tracer_provider(provider)
            log.info("OpenTelemetry tracer initialized")
        except Exception as exc:
            log.warning(f"OpenTelemetry initialization skipped: {exc}")


def prometheus_response() -> Response:
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)
