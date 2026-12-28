from __future__ import annotations

import time
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from sentinelx_api.api.v1.router import api_router
from sentinelx_api.core.config import get_settings
from sentinelx_api.core.logging import configure_logging, get_logger
from sentinelx_api.core.metrics import HTTP_LATENCY, HTTP_REQUESTS, init_observability, prometheus_response
from sentinelx_api.db.session import dispose_engine, get_session_factory
from sentinelx_api.services.seed_service import ensure_seed_data

settings = get_settings()
configure_logging(settings.sentinelx_log_level, settings.sentinelx_log_format)
log = get_logger("sentinelx.api")


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        start = time.perf_counter()
        response = await call_next(request)
        elapsed = time.perf_counter() - start
        path = request.url.path
        HTTP_REQUESTS.labels(method=request.method, path=path, status=str(response.status_code)).inc()
        HTTP_LATENCY.labels(method=request.method, path=path).observe(elapsed)

        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; object-src 'none'"
        if path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    settings.validate_production_safety()
    init_observability(settings)
    if settings.sentinelx_env in {"development", "test"} and settings.sentinelx_demo_mode:
        try:
            async with get_session_factory()() as db:
                res = await ensure_seed_data(db, settings)
                log.info(f"Startup bootstrap check: {res.get('status')}")
        except Exception as exc:
            log.warning(f"Startup seed skipped (run migrations first if clean DB): {exc}")
    yield
    await dispose_engine()


def create_app() -> FastAPI:
    docs_url = "/docs" if settings.sentinelx_api_docs_enabled and settings.sentinelx_env != "production" else None
    redoc_url = "/redoc" if settings.sentinelx_api_docs_enabled and settings.sentinelx_env != "production" else None
    openapi_url = "/openapi.json" if settings.sentinelx_api_docs_enabled and settings.sentinelx_env != "production" else None

    app = FastAPI(
        title="SentinelX Enterprise SOC API",
        version="1.0.0",
        docs_url=docs_url,
        redoc_url=redoc_url,
        openapi_url=openapi_url,
        lifespan=lifespan,
    )
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-CSRF-Token", "X-SentinelX-Signature"],
    )

    @app.get("/healthz", tags=["System"])
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "env": settings.sentinelx_env}

    @app.get("/metrics", tags=["System"])
    async def metrics():
        if not settings.prometheus_enabled:
            return JSONResponse({"detail": "Metrics disabled"}, status_code=404)
        return prometheus_response()

    app.include_router(api_router)
    return app


app = create_app()
