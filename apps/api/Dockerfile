FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN groupadd --system sentinelx && useradd --system --gid sentinelx sentinelx \
    && apt-get update && apt-get install -y --no-install-recommends curl libpq5 \
    && rm -rf /var/lib/apt/lists/*

COPY apps/api/pyproject.toml apps/api/requirements.txt ./apps/api/
RUN pip install -r apps/api/requirements.txt

COPY apps/api ./apps/api
COPY services ./services
COPY ml ./ml
COPY migrations ./migrations
COPY packages ./packages
COPY infrastructure/scripts ./infrastructure/scripts

RUN pip install -e apps/api --no-deps && mkdir -p /app/ml/models /app/mlruns /app/ml/models/reports \
    && chown -R sentinelx:sentinelx /app

USER sentinelx

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD curl -fsS http://127.0.0.1:8000/healthz || exit 1
CMD ["sh", "-c", "alembic -c migrations/alembic.ini upgrade head && uvicorn sentinelx_api.main:app --host 0.0.0.0 --port 8000"]
