from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinelx_api.core.security import require_permissions
from sentinelx_api.db.base import utcnow
from sentinelx_api.db.models import (
    AuditLog,
    Incident,
    IncidentComment,
    IncidentEvidence,
    IncidentEvent,
    SecurityEvent,
    User,
)
from sentinelx_api.db.session import get_db
from sentinelx_api.schemas.common import (
    IncidentAssignRequest,
    IncidentCommentCreate,
    IncidentCreate,
    IncidentEvidenceCreate,
    IncidentUpdate,
)
from sentinelx_api.services.graph_service import build_incident_attack_graph

router = APIRouter(prefix="/incidents", tags=["Incidents"])


def _serialize_inc(i: Incident) -> dict[str, Any]:
    return {
        "id": i.id,
        "organization_id": i.organization_id,
        "title": i.title,
        "description": i.description,
        "severity": i.severity,
        "status": i.status,
        "risk_score": i.risk_score,
        "confidence": i.confidence,
        "epistemic_level": i.epistemic_level,
        "detection_source": i.detection_source,
        "assigned_to_id": i.assigned_to_id,
        "primary_asset_id": i.primary_asset_id,
        "investigation_notes": i.investigation_notes,
        "resolution_summary": i.resolution_summary,
        "analyst_conclusion": i.analyst_conclusion,
        "mttd_seconds": i.mttd_seconds,
        "mttr_seconds": i.mttr_seconds,
        "is_synthetic": i.is_synthetic,
        "created_at": i.created_at.isoformat(),
        "updated_at": i.updated_at.isoformat(),
    }


@router.get("")
async def list_incidents(
    status_filter: str | None = Query(None, alias="status"),
    severity: str | None = Query(None),
    user: User = Depends(require_permissions("incidents:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(Incident).where(Incident.organization_id == user.organization_id)
    if status_filter:
        stmt = stmt.where(Incident.status == status_filter.lower())
    if severity:
        stmt = stmt.where(Incident.severity == severity.lower())
    rows = (await db.execute(stmt.order_by(Incident.created_at.desc()).limit(200))).scalars().all()
    return {"items": [_serialize_inc(r) for r in rows]}


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_incident(
    body: IncidentCreate,
    user: User = Depends(require_permissions("incidents:write")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    inc = Incident(
        organization_id=user.organization_id,
        title=body.title,
        description=body.description,
        severity=body.severity,
        status="new",
        risk_score=75.0 if body.severity in {"critical", "high"} else 45.0,
        confidence=0.85,
        epistemic_level="analyst_conclusion",
        detection_source="analyst_created",
        primary_asset_id=body.primary_asset_id,
    )
    db.add(inc)
    await db.flush()
    for ev_id in body.event_ids:
        ev = (await db.execute(select(SecurityEvent).where(SecurityEvent.id == ev_id, SecurityEvent.organization_id == user.organization_id))).scalar_one_or_none()
        if ev:
            db.add(IncidentEvent(incident_id=inc.id, event_id=ev.id))
    db.add(
        AuditLog(
            organization_id=user.organization_id,
            actor_user_id=user.id,
            actor_email=user.email,
            action="incident.created",
            resource_type="incident",
            resource_id=inc.id,
            details_json={"title": inc.title, "severity": inc.severity},
        )
    )
    await db.flush()
    await build_incident_attack_graph(db, user.organization_id, inc.id)
    await db.commit()
    return _serialize_inc(inc)


@router.get("/{incident_id}")
async def get_incident(
    incident_id: str,
    user: User = Depends(require_permissions("incidents:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    inc = (await db.execute(select(Incident).where(Incident.id == incident_id, Incident.organization_id == user.organization_id))).scalar_one_or_none()
    if not inc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")

    events = (
        await db.execute(
            select(SecurityEvent)
            .join(IncidentEvent, IncidentEvent.event_id == SecurityEvent.id)
            .where(IncidentEvent.incident_id == incident_id, SecurityEvent.organization_id == user.organization_id)
            .order_by(SecurityEvent.event_timestamp.asc())
        )
    ).scalars().all()
    comments = (
        await db.execute(select(IncidentComment).where(IncidentComment.incident_id == incident_id).order_by(IncidentComment.created_at.asc()))
    ).scalars().all()
    evidence = (
        await db.execute(select(IncidentEvidence).where(IncidentEvidence.incident_id == incident_id).order_by(IncidentEvidence.created_at.asc()))
    ).scalars().all()

    data = _serialize_inc(inc)
    data["events"] = [
        {
            "id": e.id,
            "event_timestamp": e.event_timestamp.isoformat(),
            "source": e.source,
            "event_type": e.event_type,
            "source_ip": e.source_ip,
            "destination_ip": e.destination_ip,
            "asset_name": e.asset_name,
            "severity": e.severity,
        }
        for e in events
    ]
    data["comments"] = [
        {"id": c.id, "author_id": c.author_id, "body": c.body, "epistemic_level": c.epistemic_level, "created_at": c.created_at.isoformat()}
        for c in comments
    ]
    data["evidence"] = [
        {"id": ev.id, "title": ev.title, "evidence_type": ev.evidence_type, "reference_uri": ev.reference_uri, "sha256": ev.sha256, "epistemic_level": ev.epistemic_level, "created_at": ev.created_at.isoformat()}
        for ev in evidence
    ]
    return data


@router.patch("/{incident_id}")
async def update_incident(
    incident_id: str,
    body: IncidentUpdate,
    user: User = Depends(require_permissions("incidents:write")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    inc = (await db.execute(select(Incident).where(Incident.id == incident_id, Incident.organization_id == user.organization_id))).scalar_one_or_none()
    if not inc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    if body.status is not None:
        inc.status = body.status
        if body.status in {"resolved", "closed"} and inc.resolved_at is None:
            now = utcnow()
            created = inc.created_at.replace(tzinfo=now.tzinfo) if inc.created_at.tzinfo is None else inc.created_at
            inc.resolved_at = now
            inc.mttr_seconds = max(1, int((now - created).total_seconds()))
    if body.severity is not None:
        inc.severity = body.severity
    if body.investigation_notes is not None:
        inc.investigation_notes = body.investigation_notes
    if body.resolution_summary is not None:
        inc.resolution_summary = body.resolution_summary
    if body.analyst_conclusion is not None:
        inc.analyst_conclusion = body.analyst_conclusion
        inc.epistemic_level = "analyst_conclusion"
    db.add(
        AuditLog(
            organization_id=user.organization_id,
            actor_user_id=user.id,
            actor_email=user.email,
            action="incident.updated",
            resource_type="incident",
            resource_id=inc.id,
            details_json=body.model_dump(exclude_none=True),
        )
    )
    await db.commit()
    return _serialize_inc(inc)


@router.post("/{incident_id}/comments", status_code=status.HTTP_201_CREATED)
async def add_comment(
    incident_id: str,
    body: IncidentCommentCreate,
    user: User = Depends(require_permissions("incidents:write")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    inc = (await db.execute(select(Incident).where(Incident.id == incident_id, Incident.organization_id == user.organization_id))).scalar_one_or_none()
    if not inc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    c = IncidentComment(organization_id=user.organization_id, incident_id=inc.id, author_id=user.id, body=body.body)
    db.add(c)
    db.add(AuditLog(organization_id=user.organization_id, actor_user_id=user.id, actor_email=user.email, action="incident.comment.added", resource_type="incident", resource_id=inc.id))
    await db.commit()
    return {"id": c.id, "body": c.body, "created_at": c.created_at.isoformat()}


@router.post("/{incident_id}/assign")
async def assign_incident(
    incident_id: str,
    body: IncidentAssignRequest,
    user: User = Depends(require_permissions("incidents:assign")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    inc = (await db.execute(select(Incident).where(Incident.id == incident_id, Incident.organization_id == user.organization_id))).scalar_one_or_none()
    if not inc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    if body.assigned_to_id:
        assignee = (await db.execute(select(User).where(User.id == body.assigned_to_id, User.organization_id == user.organization_id))).scalar_one_or_none()
        if not assignee:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assignee user not found in organization")
    inc.assigned_to_id = body.assigned_to_id
    db.add(AuditLog(organization_id=user.organization_id, actor_user_id=user.id, actor_email=user.email, action="incident.assigned", resource_type="incident", resource_id=inc.id, details_json={"assigned_to_id": body.assigned_to_id}))
    await db.commit()
    return _serialize_inc(inc)


@router.post("/{incident_id}/evidence", status_code=status.HTTP_201_CREATED)
async def add_evidence(
    incident_id: str,
    body: IncidentEvidenceCreate,
    user: User = Depends(require_permissions("incidents:write")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    inc = (await db.execute(select(Incident).where(Incident.id == incident_id, Incident.organization_id == user.organization_id))).scalar_one_or_none()
    if not inc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    ev = IncidentEvidence(
        organization_id=user.organization_id,
        incident_id=inc.id,
        added_by_id=user.id,
        title=body.title,
        evidence_type=body.evidence_type,
        reference_uri=body.reference_uri,
        sha256=body.sha256,
        epistemic_level="observed_fact",
        metadata_json=body.metadata_json,
    )
    db.add(ev)
    db.add(AuditLog(organization_id=user.organization_id, actor_user_id=user.id, actor_email=user.email, action="incident.evidence.added", resource_type="incident", resource_id=inc.id))
    await db.commit()
    return {"id": ev.id, "title": ev.title, "created_at": ev.created_at.isoformat()}
