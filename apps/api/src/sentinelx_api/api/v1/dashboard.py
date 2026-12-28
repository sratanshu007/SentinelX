from __future__ import annotations

from collections import Counter, defaultdict
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinelx_api.core.config import Settings, get_settings
from sentinelx_api.core.security import effective_org_id, require_permissions
from sentinelx_api.db.base import utcnow
from sentinelx_api.db.models import (
    Asset,
    Detection,
    DetectionRule,
    Incident,
    MLModel,
    MLModelVersion,
    Organization,
    SecurityEvent,
    User,
)
from sentinelx_api.db.session import get_db

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/summary")
async def dashboard_summary(
    hours: int = Query(24, ge=1, le=720),
    org_id: str | None = Query(None),
    user: User = Depends(require_permissions("dashboard:read")),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    target_org = effective_org_id(user, org_id)
    since = utcnow() - timedelta(hours=hours)

    org = (await db.execute(select(Organization).where(Organization.id == target_org))).scalar_one_or_none()
    events = list(
        (
            await db.execute(
                select(SecurityEvent).where(
                    SecurityEvent.organization_id == target_org,
                    SecurityEvent.event_timestamp >= since,
                )
            )
        )
        .scalars()
        .all()
    )
    incidents = list(
        (await db.execute(select(Incident).where(Incident.organization_id == target_org).order_by(Incident.created_at.desc())))
        .scalars()
        .all()
    )
    assets = list((await db.execute(select(Asset).where(Asset.organization_id == target_org))).scalars().all())
    detections = list(
        (await db.execute(select(Detection).where(Detection.organization_id == target_org, Detection.created_at >= since)))
        .scalars()
        .all()
    )
    rules = {r.id: r for r in (await db.execute(select(DetectionRule).where(DetectionRule.organization_id == target_org))).scalars().all()}
    ml_rows = (
        await db.execute(
            select(MLModel, MLModelVersion)
            .join(MLModelVersion, MLModel.id == MLModelVersion.model_id)
            .where(MLModel.organization_id == target_org)
        )
    ).all()

    total_events = len(events)
    eps = round(total_events / max(1, hours * 3600), 4)
    active_incidents = [i for i in incidents if i.status not in {"resolved", "closed"}]
    critical_incidents = [i for i in active_incidents if i.severity == "critical"]
    high_risk_assets = [a for a in assets if a.risk_score >= 60.0]

    mttd_vals = [i.mttd_seconds for i in incidents if i.mttd_seconds is not None]
    mttr_vals = [i.mttr_seconds for i in incidents if i.mttr_seconds is not None]
    avg_mttd = round(sum(mttd_vals) / len(mttd_vals), 1) if mttd_vals else None
    avg_mttr = round(sum(mttr_vals) / len(mttr_vals), 1) if mttr_vals else None

    # Held-out ML evaluation summary from real trained model versions
    xgb_metrics = next((mv.metrics_json for m, mv in ml_rows if m.algorithm == "xgboost"), {})
    f1_acc = xgb_metrics.get("f1_score")
    roc_auc = xgb_metrics.get("roc_auc")
    healthy_models = sum(1 for m, mv in ml_rows if mv.drift_json.get("overall_status", "healthy") == "healthy")

    sev_counts = Counter(e.severity for e in events)
    src_counts = Counter(e.source for e in events)
    cat_counts = Counter(rules[d.rule_id].category if d.rule_id and d.rule_id in rules else d.source_type for d in detections)
    geo_counts = Counter(e.geo_country for e in events if e.geo_country)
    rule_hits = Counter(rules[d.rule_id].name for d in detections if d.rule_id and d.rule_id in rules)

    # Event volume over time buckets
    buckets: dict[str, dict[str, Any]] = defaultdict(lambda: {"bucket": "", "total": 0, "critical_high": 0})
    for ev in events:
        ts = ev.event_timestamp
        key = ts.strftime("%m-%d %H:00")
        b = buckets[key]
        b["bucket"] = key
        b["total"] += 1
        if ev.severity in {"critical", "high"}:
            b["critical_high"] += 1

    demo_mode = bool((org.settings_json or {}).get("demo_mode", settings.sentinelx_demo_mode)) if org else settings.sentinelx_demo_mode
    contains_synthetic = demo_mode or any(e.is_synthetic for e in events) or any(i.is_synthetic for i in incidents)

    return {
        "demo_mode": contains_synthetic,
        "demo_notice": "DEMO DATA ACTIVE — displaying synthetic telemetry alongside ingested records." if contains_synthetic else None,
        "window_hours": hours,
        "kpis": {
            "total_events": total_events,
            "events_per_second": eps,
            "active_incidents": len(active_incidents),
            "critical_incidents": len(critical_incidents),
            "high_risk_assets": len(high_risk_assets),
            "detection_accuracy_f1": f1_acc,
            "model_roc_auc": roc_auc,
            "model_health": f"{healthy_models}/{len(ml_rows)} healthy" if ml_rows else "no models trained",
            "mttd_seconds": avg_mttd,
            "mttr_seconds": avg_mttr,
        },
        "charts": {
            "event_volume": sorted(buckets.values(), key=lambda x: x["bucket"]),
            "severity_distribution": [{"severity": s, "count": sev_counts.get(s, 0)} for s in ["critical", "high", "medium", "low", "informational"]],
            "detection_source_breakdown": [{"source": k, "count": v} for k, v in src_counts.items()],
            "attack_category_distribution": [{"category": k, "count": v} for k, v in cat_counts.items()],
            "geo_distribution": [{"country": k, "count": v} for k, v in geo_counts.most_common(10)],
            "top_detection_rules": [{"rule": k, "hits": v} for k, v in rule_hits.most_common(6)],
            "top_affected_assets": [
                {"id": a.id, "hostname": a.hostname, "ip_address": a.ip_address, "criticality": a.criticality, "risk_score": a.risk_score}
                for a in sorted(assets, key=lambda x: x.risk_score, reverse=True)[:5]
            ],
            "model_performance": [
                {
                    "name": m.name,
                    "algorithm": m.algorithm,
                    "status": m.status,
                    "is_experimental": m.is_experimental,
                    "metrics": mv.metrics_json,
                    "drift_status": mv.drift_json.get("overall_status", "unknown"),
                }
                for m, mv in ml_rows
            ],
        },
        "recent_incidents": [
            {
                "id": inc.id,
                "title": inc.title,
                "severity": inc.severity,
                "status": inc.status,
                "risk_score": inc.risk_score,
                "confidence": inc.confidence,
                "epistemic_level": inc.epistemic_level,
                "detection_source": inc.detection_source,
                "created_at": inc.created_at.isoformat(),
                "is_synthetic": inc.is_synthetic,
            }
            for inc in incidents[:15]
        ],
    }


@router.get("/trends")
async def dashboard_trends(
    days: int = Query(7, ge=1, le=90),
    user: User = Depends(require_permissions("dashboard:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    since = utcnow() - timedelta(days=days)
    incidents = (
        await db.execute(select(Incident).where(Incident.organization_id == user.organization_id, Incident.created_at >= since))
    ).scalars().all()
    by_day: dict[str, dict[str, Any]] = defaultdict(lambda: {"date": "", "incidents": 0, "critical": 0, "resolved": 0})
    for inc in incidents:
        k = inc.created_at.strftime("%Y-%m-%d")
        row = by_day[k]
        row["date"] = k
        row["incidents"] += 1
        if inc.severity == "critical":
            row["critical"] += 1
        if inc.status in {"resolved", "closed"}:
            row["resolved"] += 1
    return {"days": days, "incident_trend": sorted(by_day.values(), key=lambda x: x["date"])}


@router.get("/health")
async def dashboard_health(
    user: User = Depends(require_permissions("dashboard:read")),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    return {
        "api": "healthy",
        "database": "connected",
        "kafka_streaming": "enabled" if settings.kafka_enabled else "disabled (direct DB+WS mode)",
        "object_storage": "enabled" if settings.s3_enabled else "local filesystem fallback",
        "opensearch": "enabled" if settings.opensearch_enabled else "postgresql/sql fallback",
        "llm_copilot": settings.llm_provider if settings.llm_provider != "deterministic" else "deterministic_fallback",
        "organization_id": user.organization_id,
    }
