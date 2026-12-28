from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinelx_api.core.security import require_permissions
from sentinelx_api.db.models import AuditLog, Detection, DetectionRule, Organization, User
from sentinelx_api.db.session import get_db
from sentinelx_api.schemas.common import DetectionRuleCreate, DetectionRuleUpdate, RiskWeightsUpdate
from services.detection.risk_engine import DEFAULT_WEIGHTS

router = APIRouter(prefix="/detections", tags=["Threat Detection"])


@router.get("")
async def list_detections(
    severity: str | None = Query(None),
    source_type: str | None = Query(None),
    user: User = Depends(require_permissions("detections:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(Detection).where(Detection.organization_id == user.organization_id)
    if severity:
        stmt = stmt.where(Detection.severity == severity.lower())
    if source_type:
        stmt = stmt.where(Detection.source_type == source_type.lower())
    rows = (await db.execute(stmt.order_by(Detection.created_at.desc()).limit(200))).scalars().all()
    return {
        "items": [
            {
                "id": d.id,
                "event_id": d.event_id,
                "rule_id": d.rule_id,
                "source_type": d.source_type,
                "epistemic_level": d.epistemic_level,
                "title": d.title,
                "severity": d.severity,
                "confidence": d.confidence,
                "risk_score": d.risk_score,
                "risk_category": d.risk_category,
                "scoring_version": d.scoring_version,
                "explanation_json": d.explanation_json,
                "created_at": d.created_at.isoformat(),
            }
            for d in rows
        ]
    }


@router.get("/rules")
async def list_rules(
    user: User = Depends(require_permissions("detections:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rows = (
        await db.execute(
            select(DetectionRule)
            .where(DetectionRule.organization_id == user.organization_id)
            .order_by(DetectionRule.rule_key.asc(), DetectionRule.version.desc())
        )
    ).scalars().all()
    return {
        "items": [
            {
                "id": r.id,
                "rule_key": r.rule_key,
                "name": r.name,
                "description": r.description,
                "category": r.category,
                "severity": r.severity,
                "confidence": r.confidence,
                "version": r.version,
                "enabled": r.enabled,
                "condition_json": r.condition_json,
                "mitre_tactic": r.mitre_tactic,
            }
            for r in rows
        ]
    }


@router.post("/rules", status_code=status.HTTP_201_CREATED)
async def create_rule(
    body: DetectionRuleCreate,
    user: User = Depends(require_permissions("detections:write")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    max_ver = int(
        (
            await db.execute(
                select(func.max(DetectionRule.version)).where(
                    DetectionRule.organization_id == user.organization_id,
                    DetectionRule.rule_key == body.rule_key,
                )
            )
        ).scalar_one()
        or 0
    )
    rule = DetectionRule(
        organization_id=user.organization_id,
        rule_key=body.rule_key,
        name=body.name,
        description=body.description,
        category=body.category,
        severity=body.severity,
        confidence=body.confidence,
        version=max_ver + 1,
        enabled=body.enabled,
        condition_json=body.condition_json,
        mitre_tactic=body.mitre_tactic,
    )
    db.add(rule)
    db.add(
        AuditLog(
            organization_id=user.organization_id,
            actor_user_id=user.id,
            actor_email=user.email,
            action="detection_rule.created",
            resource_type="detection_rule",
            resource_id=rule.id,
            details_json={"rule_key": rule.rule_key, "version": rule.version},
        )
    )
    await db.commit()
    return {"id": rule.id, "rule_key": rule.rule_key, "version": rule.version, "name": rule.name}


@router.patch("/rules/{rule_id}")
async def update_rule(
    rule_id: str,
    body: DetectionRuleUpdate,
    user: User = Depends(require_permissions("detections:write")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rule = (
        await db.execute(select(DetectionRule).where(DetectionRule.id == rule_id, DetectionRule.organization_id == user.organization_id))
    ).scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Detection rule not found")
    for field in ["name", "description", "severity", "confidence", "enabled", "condition_json"]:
        val = getattr(body, field)
        if val is not None:
            setattr(rule, field, val)
    db.add(
        AuditLog(
            organization_id=user.organization_id,
            actor_user_id=user.id,
            actor_email=user.email,
            action="detection_rule.updated",
            resource_type="detection_rule",
            resource_id=rule.id,
            details_json=body.model_dump(exclude_none=True),
        )
    )
    await db.commit()
    return {"id": rule.id, "enabled": rule.enabled, "severity": rule.severity, "version": rule.version}


@router.get("/risk-weights")
async def get_risk_weights(
    user: User = Depends(require_permissions("detections:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, float]:
    org = (await db.execute(select(Organization).where(Organization.id == user.organization_id))).scalar_one_or_none()
    return dict((org.settings_json or {}).get("risk_weights") or DEFAULT_WEIGHTS) if org else dict(DEFAULT_WEIGHTS)


@router.post("/risk-weights")
async def update_risk_weights(
    body: RiskWeightsUpdate,
    user: User = Depends(require_permissions("detections:write")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    org = (await db.execute(select(Organization).where(Organization.id == user.organization_id))).scalar_one()
    cfg = dict(org.settings_json or {})
    cfg["risk_weights"] = body.model_dump()
    org.settings_json = cfg
    db.add(
        AuditLog(
            organization_id=user.organization_id,
            actor_user_id=user.id,
            actor_email=user.email,
            action="risk_weights.updated",
            resource_type="organization",
            resource_id=org.id,
            details_json=cfg["risk_weights"],
        )
    )
    await db.commit()
    return {"status": "updated", "risk_weights": cfg["risk_weights"]}


@router.get("/{detection_id}")
async def get_detection(
    detection_id: str,
    user: User = Depends(require_permissions("detections:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    d = (
        await db.execute(select(Detection).where(Detection.id == detection_id, Detection.organization_id == user.organization_id))
    ).scalar_one_or_none()
    if not d:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Detection not found")
    return {
        "id": d.id,
        "event_id": d.event_id,
        "source_type": d.source_type,
        "epistemic_level": d.epistemic_level,
        "title": d.title,
        "severity": d.severity,
        "confidence": d.confidence,
        "risk_score": d.risk_score,
        "risk_category": d.risk_category,
        "scoring_version": d.scoring_version,
        "explanation_json": d.explanation_json,
        "created_at": d.created_at.isoformat(),
    }
