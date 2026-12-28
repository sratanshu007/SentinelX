from __future__ import annotations

from celery import Celery

from sentinelx_api.core.config import get_settings

settings = get_settings()

celery_app = Celery(
    "sentinelx_worker",
    broker=settings.celery_broker_url,
    backend=settings.celery_result_backend,
)
celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,
    timezone="UTC",
)


@celery_app.task(bind=True, max_retries=3, default_retry_delay=10)
def train_ml_models_task(self, artifact_dir: str = "./ml/models") -> dict:
    try:
        from ml.training.run_pipeline import run_all_trainings

        return run_all_trainings(artifact_dir=artifact_dir, tracking_uri=settings.mlflow_tracking_uri)
    except Exception as exc:
        raise self.retry(exc=exc)
