from __future__ import annotations

import os
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from sentinelx_api.core.config import Settings
from sentinelx_api.core.security import rate_limiter
from sentinelx_api.db.base import Base
from sentinelx_api.db.session import create_engine_and_session
from sentinelx_api.services.seed_service import ensure_seed_data


@pytest.fixture
async def test_app(tmp_path: Path):
    db_file = tmp_path / "test_sentinelx.db"
    models_dir = tmp_path / "models"
    reports_dir = tmp_path / "reports"
    mlruns_dir = tmp_path / "mlruns"

    os.environ["SENTINELX_ENV"] = "test"
    os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{db_file}"
    os.environ["SYNC_DATABASE_URL"] = f"sqlite:///{db_file}"
    os.environ["ML_MODELS_DIR"] = str(models_dir)
    os.environ["REPORTS_DIR"] = str(reports_dir)
    os.environ["MLFLOW_TRACKING_URI"] = str(mlruns_dir)

    rate_limiter.reset()
    test_settings = Settings(
        sentinelx_env="test",
        database_url=f"sqlite+aiosqlite:///{db_file}",
        sync_database_url=f"sqlite:///{db_file}",
        ml_models_dir=str(models_dir),
        reports_dir=str(reports_dir),
        mlflow_tracking_uri=str(mlruns_dir),
        jwt_secret_key="test-secret-key-for-sentinelx-pytest-only-64-chars-minimum-1234",
        sentinelx_demo_mode=True,
    )

    engine, factory = create_engine_and_session(test_settings.database_url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with factory() as db:
        await ensure_seed_data(db, test_settings)

    from sentinelx_api.main import create_app
    from sentinelx_api.core.config import get_settings as orig_get_settings
    from sentinelx_api.db.session import get_db as orig_get_db

    app = create_app()

    async def override_get_db():
        async with factory() as session:
            try:
                yield session
            except Exception:
                await session.rollback()
                raise

    app.dependency_overrides[orig_get_db] = override_get_db
    app.dependency_overrides[orig_get_settings] = lambda: test_settings

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client, factory, test_settings

    await engine.dispose()
