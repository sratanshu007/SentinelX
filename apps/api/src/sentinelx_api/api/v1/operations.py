from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ml.features.extractor import extract_features_from_event
from ml.training.isolation_forest_trainer import predict_isolation_forest, train_isolation_forest
from ml.training.sequence_trainer import predict_sequence, train_sequence_model
from ml.training.xgboost_trainer import predict_xgboost, train_xgboost_classifier
from sentinelx_api.core.config import Settings, get_settings
from sentinelx_api.core.security import require_permissions
from sentinelx_api.db.base import utcnow
from sentinelx_api.db.models import (
    AuditLog,
    Asset,
    Incident,
    MLModel,
    MLModelVersion,
    MLPrediction,
    MLTrainingRun,
    SecurityEvent,
    ThreatIndicator,
    ThreatSource,
    User,
)
from sentinelx_api.db.session import get_db
from sentinelx_api.schemas.common import (
    AssetCreate,
    AssetUpdate,
    IndicatorCreate,
    MLPredictRequest,
    MLTrainingRequest,
    ThreatSourceCreate,
)
from sentinelx_api.services.intel_service import provider_statuses

router = APIRouter(tags=["Intelligence, Assets & ML"])


@router.get("/threat-intel")
async def list_threat_intel(
    ioc_type: str | None = Query(None),
    user: User = Depends(require_permissions("threat_intel:read")),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    stmt = select(ThreatIndicator).where(ThreatIndicator.organization_id == user.organization_id)
    if ioc_type:
        stmt = stmt.where(ThreatIndicator.ioc_type == ioc_type.lower())
    indicators = (await db.execute(stmt.order_by(ThreatIndicator.last_seen_at.desc()))).scalars().all()
    sources = (await db.execute(select(ThreatSource).where(ThreatSource.organization_id == user.organization_id))).scalars().all()
    return {
        "indicators": [
            {
                "id": i.id,
                "indicator": i.indicator,
                "ioc_type": i.ioc_type,
                "source_name": i.source_name,
                "reputation": i.reputation,
                "confidence": i.confidence,
                "first_seen_at": i.first_seen_at.isoformat(),
                "last_seen_at": i.last_seen_at.isoformat(),
                "expires_at": i.expires_at.isoformat() if i.expires_at else None,
                "analyst_notes": i.analyst_notes,
            }
            for i in indicators
        ],
        "sources": [
            {
                "id": s.id,
                "name": s.name,
                "provider_type": s.provider_type,
                "enabled": s.enabled,
                "configured": s.configured,
                "rate_limit_per_min": s.rate_limit_per_min,
            }
            for s in sources
        ]
        or provider_statuses(settings),
    }


@router.post("/threat-intel/indicators", status_code=status.HTTP_201_CREATED)
async def create_indicator(
    body: IndicatorCreate,
    user: User = Depends(require_permissions("threat_intel:write")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    existing = (
        await db.execute(
            select(ThreatIndicator).where(
                ThreatIndicator.organization_id == user.organization_id,
                ThreatIndicator.ioc_type == body.ioc_type,
                ThreatIndicator.indicator == body.indicator.strip(),
            )
        )
    ).scalar_one_or_none()
    if existing:
        existing.reputation = body.reputation
        existing.confidence = body.confidence
        existing.last_seen_at = utcnow()
        existing.analyst_notes = body.analyst_notes or existing.analyst_notes
        ind = existing
    else:
        ind = ThreatIndicator(
            organization_id=user.organization_id,
            indicator=body.indicator.strip(),
            ioc_type=body.ioc_type,
            source_name=body.source_name,
            reputation=body.reputation,
            confidence=body.confidence,
            analyst_notes=body.analyst_notes,
        )
        db.add(ind)
    db.add(AuditLog(organization_id=user.organization_id, actor_user_id=user.id, actor_email=user.email, action="threat_intel.indicator.upserted", resource_type="threat_indicator", details_json={"indicator": body.indicator, "ioc_type": body.ioc_type}))
    await db.commit()
    return {"id": ind.id, "indicator": ind.indicator, "ioc_type": ind.ioc_type, "reputation": ind.reputation}


@router.get("/threat-intel/sources")
async def list_threat_sources(
    user: User = Depends(require_permissions("threat_intel:read")),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    rows = (await db.execute(select(ThreatSource).where(ThreatSource.organization_id == user.organization_id))).scalars().all()
    if rows:
        return {"items": [{"id": s.id, "name": s.name, "provider_type": s.provider_type, "enabled": s.enabled, "configured": s.configured, "rate_limit_per_min": s.rate_limit_per_min} for s in rows]}
    return {"items": provider_statuses(settings)}


@router.post("/threat-intel/sources", status_code=status.HTTP_201_CREATED)
async def create_threat_source(
    body: ThreatSourceCreate,
    user: User = Depends(require_permissions("threat_intel:write")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    src = ThreatSource(
        organization_id=user.organization_id,
        name=body.name,
        provider_type=body.provider_type,
        enabled=False,  # stays disabled until secret credentials configured securely in environment
        configured=False,
        rate_limit_per_min=body.rate_limit_per_min,
    )
    db.add(src)
    await db.commit()
    return {"id": src.id, "name": src.name, "enabled": src.enabled, "configured": src.configured}


@router.get("/assets")
async def list_assets(
    criticality: str | None = Query(None),
    user: User = Depends(require_permissions("assets:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(Asset).where(Asset.organization_id == user.organization_id)
    if criticality:
        stmt = stmt.where(Asset.criticality == criticality.lower())
    rows = (await db.execute(stmt.order_by(Asset.risk_score.desc()))).scalars().all()
    return {
        "items": [
            {
                "id": a.id,
                "hostname": a.hostname,
                "ip_address": a.ip_address,
                "operating_system": a.operating_system,
                "asset_type": a.asset_type,
                "business_owner": a.business_owner,
                "environment": a.environment,
                "criticality": a.criticality,
                "monitoring_status": a.monitoring_status,
                "risk_score": a.risk_score,
                "last_seen_at": a.last_seen_at.isoformat(),
                "is_synthetic": a.is_synthetic,
            }
            for a in rows
        ]
    }


@router.post("/assets", status_code=status.HTTP_201_CREATED)
async def create_asset(
    body: AssetCreate,
    user: User = Depends(require_permissions("assets:write")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    a = Asset(
        organization_id=user.organization_id,
        hostname=body.hostname,
        ip_address=body.ip_address,
        operating_system=body.operating_system,
        asset_type=body.asset_type,
        business_owner=body.business_owner,
        environment=body.environment,
        criticality=body.criticality,
        tags_json=body.tags_json,
    )
    db.add(a)
    db.add(AuditLog(organization_id=user.organization_id, actor_user_id=user.id, actor_email=user.email, action="asset.created", resource_type="asset", details_json={"hostname": body.hostname}))
    await db.commit()
    return {"id": a.id, "hostname": a.hostname, "ip_address": a.ip_address, "criticality": a.criticality, "risk_score": a.risk_score}


@router.get("/assets/{asset_id}")
async def get_asset(
    asset_id: str,
    user: User = Depends(require_permissions("assets:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    a = (await db.execute(select(Asset).where(Asset.id == asset_id, Asset.organization_id == user.organization_id))).scalar_one_or_none()
    if not a:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    incs = (await db.execute(select(Incident).where(Incident.organization_id == user.organization_id, Incident.primary_asset_id == a.id))).scalars().all()
    return {
        "id": a.id,
        "hostname": a.hostname,
        "ip_address": a.ip_address,
        "operating_system": a.operating_system,
        "asset_type": a.asset_type,
        "business_owner": a.business_owner,
        "environment": a.environment,
        "criticality": a.criticality,
        "monitoring_status": a.monitoring_status,
        "risk_score": a.risk_score,
        "last_seen_at": a.last_seen_at.isoformat(),
        "related_incidents": [{"id": i.id, "title": i.title, "severity": i.severity, "status": i.status} for i in incs],
    }


@router.patch("/assets/{asset_id}")
async def update_asset(
    asset_id: str,
    body: AssetUpdate,
    user: User = Depends(require_permissions("assets:write")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    a = (await db.execute(select(Asset).where(Asset.id == asset_id, Asset.organization_id == user.organization_id))).scalar_one_or_none()
    if not a:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    if body.monitoring_status is not None:
        a.monitoring_status = body.monitoring_status
    if body.criticality is not None:
        a.criticality = body.criticality
    if body.business_owner is not None:
        a.business_owner = body.business_owner
    await db.commit()
    return {"id": a.id, "hostname": a.hostname, "criticality": a.criticality, "monitoring_status": a.monitoring_status}


@router.get("/ml/models")
async def list_ml_models(
    user: User = Depends(require_permissions("ml:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    models = (await db.execute(select(MLModel).where(MLModel.organization_id == user.organization_id))).scalars().all()
    items = []
    for m in models:
        versions = (await db.execute(select(MLModelVersion).where(MLModelVersion.model_id == m.id).order_by(MLModelVersion.created_at.desc()))).scalars().all()
        runs = (await db.execute(select(MLTrainingRun).where(MLTrainingRun.model_id == m.id).order_by(MLTrainingRun.created_at.desc()).limit(5))).scalars().all()
        items.append(
            {
                "id": m.id,
                "model_key": m.model_key,
                "name": m.name,
                "algorithm": m.algorithm,
                "task_type": m.task_type,
                "status": m.status,
                "is_experimental": m.is_experimental,
                "feature_schema": m.feature_schema_json,
                "versions": [
                    {
                        "id": v.id,
                        "version": v.version,
                        "stage": v.stage,
                        "mlflow_run_id": v.mlflow_run_id,
                        "metrics": v.metrics_json,
                        "drift": v.drift_json,
                        "created_at": v.created_at.isoformat(),
                    }
                    for v in versions
                ],
                "training_runs": [
                    {
                        "id": r.id,
                        "dataset_name": r.dataset_name,
                        "dataset_rows": r.dataset_rows,
                        "metrics": r.metrics_json,
                        "status": r.status,
                        "created_at": r.created_at.isoformat(),
                    }
                    for r in runs
                ],
            }
        )
    return {"items": items}


@router.get("/ml/models/{model_id}/metrics")
async def get_model_metrics(
    model_id: str,
    user: User = Depends(require_permissions("ml:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    m = (await db.execute(select(MLModel).where(MLModel.id == model_id, MLModel.organization_id == user.organization_id))).scalar_one_or_none()
    if not m:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="ML model not found")
    versions = (await db.execute(select(MLModelVersion).where(MLModelVersion.model_id == m.id).order_by(MLModelVersion.created_at.desc()))).scalars().all()
    latest = versions[0] if versions else None
    return {
        "model_id": m.id,
        "name": m.name,
        "algorithm": m.algorithm,
        "status": m.status,
        "is_experimental": m.is_experimental,
        "latest_version": latest.version if latest else None,
        "metrics": latest.metrics_json if latest else {},
        "drift": latest.drift_json if latest else {},
    }


@router.post("/ml/training-runs", status_code=status.HTTP_201_CREATED)
async def trigger_training_run(
    body: MLTrainingRequest,
    user: User = Depends(require_permissions("ml:train")),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    model = (
        await db.execute(select(MLModel).where(MLModel.organization_id == user.organization_id, MLModel.algorithm == body.algorithm))
    ).scalar_one_or_none()
    if not model:
        model = MLModel(
            organization_id=user.organization_id,
            model_key=f"{body.algorithm}_custom",
            name=f"SentinelX {body.algorithm}",
            algorithm=body.algorithm,
            task_type="sequence_experimental" if body.algorithm == "pytorch_sequence" else "classification",
            status="experimental" if body.algorithm == "pytorch_sequence" else "staging",
            is_experimental=body.algorithm == "pytorch_sequence",
        )
        db.add(model)
        await db.flush()

    if body.algorithm == "isolation_forest":
        res = train_isolation_forest(artifact_dir=settings.ml_models_dir, n_samples=body.sample_count)
    elif body.algorithm == "pytorch_sequence":
        res = train_sequence_model(artifact_dir=settings.ml_models_dir, n_sequences=min(600, body.sample_count))
    else:
        res = train_xgboost_classifier(artifact_dir=settings.ml_models_dir, n_samples=body.sample_count)

    existing_vers = len((await db.execute(select(MLModelVersion).where(MLModelVersion.model_id == model.id))).scalars().all())
    ver_tag = f"1.{existing_vers}.0"
    mv = MLModelVersion(
        model_id=model.id,
        version=ver_tag,
        artifact_path=res["artifact_path"],
        stage="staging",  # Never auto-promote into production without validation review!
        metrics_json=res["metrics"],
        drift_json={"overall_status": "healthy"},
    )
    run = MLTrainingRun(
        organization_id=user.organization_id,
        model_id=model.id,
        triggered_by_id=user.id,
        dataset_name=body.dataset_name,
        dataset_rows=body.sample_count,
        hyperparameters_json=body.hyperparameters,
        metrics_json=res["metrics"],
        status="completed",
        finished_at=utcnow(),
    )
    db.add_all([mv, run])
    db.add(AuditLog(organization_id=user.organization_id, actor_user_id=user.id, actor_email=user.email, action="ml.training_run.completed", resource_type="ml_model", resource_id=model.id, details_json={"algorithm": body.algorithm, "version": ver_tag}))
    await db.commit()
    return {"run_id": run.id, "model_id": model.id, "version": ver_tag, "stage": mv.stage, "metrics": res["metrics"]}


@router.post("/ml/models/{model_id}/promote")
async def promote_ml_model(
    model_id: str,
    user: User = Depends(require_permissions("ml:promote")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    m = (await db.execute(select(MLModel).where(MLModel.id == model_id, MLModel.organization_id == user.organization_id))).scalar_one_or_none()
    if not m:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="ML model not found")
    latest = (await db.execute(select(MLModelVersion).where(MLModelVersion.model_id == m.id).order_by(MLModelVersion.created_at.desc()))).scalars().first()
    if not latest or not latest.metrics_json:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot promote unvalidated model without held-out evaluation metrics")
    if m.is_experimental:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Experimental models cannot be automatically promoted to production")
    roc = float(latest.metrics_json.get("roc_auc", 0.0) or 0.0)
    if roc < 0.65:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Model validation gate blocked promotion: ROC-AUC {roc} < 0.65 threshold")
    latest.stage = "production"
    latest.approved_by_id = user.id
    m.status = "production"
    db.add(AuditLog(organization_id=user.organization_id, actor_user_id=user.id, actor_email=user.email, action="ml.model.promoted", resource_type="ml_model", resource_id=m.id, details_json={"version": latest.version, "roc_auc": roc}))
    await db.commit()
    return {"model_id": m.id, "version": latest.version, "stage": "production"}


@router.post("/ml/predict")
async def run_ml_prediction(
    body: MLPredictRequest,
    user: User = Depends(require_permissions("ml:read")),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    feats = dict(body.features)
    if body.event_id:
        ev = (await db.execute(select(SecurityEvent).where(SecurityEvent.id == body.event_id, SecurityEvent.organization_id == user.organization_id))).scalar_one_or_none()
        if not ev:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        feats = extract_features_from_event(
            bytes_in=ev.bytes_in,
            bytes_out=ev.bytes_out,
            protocol=ev.protocol,
            hour_of_day=ev.event_timestamp.hour,
            normalized_payload=ev.normalized_payload,
        )
    elif not feats:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Provide either event_id or non-empty feature dict")

    if body.algorithm == "isolation_forest":
        pred = predict_isolation_forest(feats, f"{settings.ml_models_dir}/isolation_forest_v1.joblib")
    elif body.algorithm == "pytorch_sequence":
        pred = predict_sequence([feats], f"{settings.ml_models_dir}/pytorch_sequence_exp_v1.pt")
    else:
        pred = predict_xgboost(feats, f"{settings.ml_models_dir}/xgboost_classifier_v1.joblib")

    db.add(
        MLPrediction(
            organization_id=user.organization_id,
            event_id=body.event_id,
            prediction_label=pred["prediction_label"],
            anomaly_score=pred["anomaly_score"],
            risk_score=pred["normalized_risk_score"],
            confidence=pred["confidence"],
            epistemic_level="ml_prediction",
            explanation_json={"features_used": feats, "contributions": pred.get("feature_contributions", [])},
        )
    )
    await db.commit()
    return pred
