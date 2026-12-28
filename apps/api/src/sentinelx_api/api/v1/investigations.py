from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinelx_api.core.config import Settings, get_settings
from sentinelx_api.core.security import require_permissions
from sentinelx_api.db.models import (
    AIEvidenceReference,
    AIInvestigation,
    Asset,
    AttackGraphEdge,
    AttackGraphNode,
    AuditLog,
    Detection,
    Incident,
    IncidentEvent,
    SecurityEvent,
    ThreatIndicator,
    User,
)
from sentinelx_api.db.session import get_db
from sentinelx_api.schemas.common import InvestigationAskRequest, InvestigationCreate
from sentinelx_api.services.graph_service import build_incident_attack_graph

_COPILOT_PATH = next(
    p / "services" / "ai-investigation" / "copilot.py"
    for p in Path(__file__).resolve().parents
    if (p / "services" / "ai-investigation" / "copilot.py").is_file()
)
_SPEC = importlib.util.spec_from_file_location("sentinelx_ai_copilot", _COPILOT_PATH)
assert _SPEC and _SPEC.loader
_COPILOT_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules["sentinelx_ai_copilot"] = _COPILOT_MOD
_SPEC.loader.exec_module(_COPILOT_MOD)
generate_investigation_analysis = _COPILOT_MOD.generate_investigation_analysis

router = APIRouter(tags=["AI Investigation & Attack Graph"])


async def _gather_incident_rag_inputs(db: AsyncSession, org_id: str, incident: Incident) -> dict[str, Any]:
    events = (
        await db.execute(
            select(SecurityEvent)
            .join(IncidentEvent, IncidentEvent.event_id == SecurityEvent.id)
            .where(IncidentEvent.incident_id == incident.id, SecurityEvent.organization_id == org_id)
            .order_by(SecurityEvent.event_timestamp.asc())
        )
    ).scalars().all()
    ev_ids = [e.id for e in events]
    detections = (
        (
            await db.execute(
                select(Detection).where(Detection.organization_id == org_id, Detection.event_id.in_(ev_ids))
            )
        ).scalars().all()
        if ev_ids
        else []
    )
    asset_ids = {a for a in ([incident.primary_asset_id] + [e.asset_id for e in events]) if a}
    assets = (
        (await db.execute(select(Asset).where(Asset.organization_id == org_id, Asset.id.in_(list(asset_ids))))).scalars().all()
        if asset_ids
        else []
    )
    ips = {ip for e in events for ip in (e.source_ip, e.destination_ip) if ip}
    indicators = (
        (await db.execute(select(ThreatIndicator).where(ThreatIndicator.organization_id == org_id, ThreatIndicator.indicator.in_(list(ips))))).scalars().all()
        if ips
        else []
    )
    return {
        "incident": {
            "id": incident.id,
            "title": incident.title,
            "severity": incident.severity,
            "status": incident.status,
            "risk_score": incident.risk_score,
            "detection_source": incident.detection_source,
            "analyst_conclusion": incident.analyst_conclusion,
        },
        "events": [
            {
                "id": e.id,
                "event_timestamp": e.event_timestamp.isoformat(),
                "source": e.source,
                "event_type": e.event_type,
                "source_ip": e.source_ip,
                "destination_ip": e.destination_ip,
                "destination_port": e.destination_port,
                "username": e.username,
                "severity": e.severity,
                "raw_excerpt": e.raw_excerpt,
            }
            for e in events
        ],
        "detections": [
            {
                "id": d.id,
                "source_type": d.source_type,
                "title": d.title,
                "risk_score": d.risk_score,
                "confidence": d.confidence,
                "epistemic_level": d.epistemic_level,
                "explanation_json": d.explanation_json,
            }
            for d in detections
        ],
        "assets": [
            {
                "id": a.id,
                "hostname": a.hostname,
                "ip_address": a.ip_address,
                "criticality": a.criticality,
                "environment": a.environment,
                "risk_score": a.risk_score,
            }
            for a in assets
        ],
        "indicators": [
            {
                "id": i.id,
                "ioc_type": i.ioc_type,
                "indicator": i.indicator,
                "reputation": i.reputation,
                "confidence": i.confidence,
                "source_name": i.source_name,
                "analyst_notes": i.analyst_notes,
            }
            for i in indicators
        ],
    }


def _serialize_investigation(inv: AIInvestigation, refs: list[AIEvidenceReference]) -> dict[str, Any]:
    return {
        "id": inv.id,
        "incident_id": inv.incident_id,
        "provider": inv.provider,
        "model_name": inv.model_name,
        "prompt_version": inv.prompt_version,
        "epistemic_level": inv.epistemic_level,
        "summary_text": inv.summary_text,
        "hypothesis_text": inv.hypothesis_text,
        "missing_evidence": inv.missing_evidence_json.get("items", []),
        "checklist": inv.checklist_json.get("items", []),
        "recommended_actions": inv.recommended_actions_json.get("items", []),
        "messages": inv.messages_json.get("items", []),
        "metadata": inv.metadata_json,
        "evidence_references": [
            {
                "id": r.id,
                "evidence_code": r.evidence_code,
                "source_table": r.source_table,
                "source_id": r.source_id,
                "excerpt": r.excerpt,
                "epistemic_level": r.epistemic_level,
            }
            for r in refs
        ],
        "created_at": inv.created_at.isoformat(),
    }


@router.get("/investigations")
async def list_investigations(
    user: User = Depends(require_permissions("investigations:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rows = (
        await db.execute(
            select(AIInvestigation).where(AIInvestigation.organization_id == user.organization_id).order_by(AIInvestigation.created_at.desc())
        )
    ).scalars().all()
    items = []
    for inv in rows:
        refs = (await db.execute(select(AIEvidenceReference).where(AIEvidenceReference.investigation_id == inv.id))).scalars().all()
        items.append(_serialize_investigation(inv, list(refs)))
    return {"items": items}


@router.post("/investigations", status_code=status.HTTP_201_CREATED)
async def create_investigation(
    body: InvestigationCreate,
    user: User = Depends(require_permissions("investigations:write")),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    inc = (
        await db.execute(select(Incident).where(Incident.id == body.incident_id, Incident.organization_id == user.organization_id))
    ).scalar_one_or_none()
    if not inc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")

    rag_inputs = await _gather_incident_rag_inputs(db, user.organization_id, inc)
    analysis = await generate_investigation_analysis(settings=settings, **rag_inputs)

    inv = AIInvestigation(
        organization_id=user.organization_id,
        incident_id=inc.id,
        created_by_id=user.id,
        provider=analysis["provider"],
        model_name=analysis["model_name"],
        prompt_version=analysis["prompt_version"],
        epistemic_level="ai_hypothesis",
        summary_text=analysis["summary_text"],
        hypothesis_text=analysis["hypothesis_text"],
        missing_evidence_json={"items": analysis["missing_evidence"]},
        checklist_json={"items": analysis["checklist"]},
        recommended_actions_json={"items": analysis["recommended_actions"]},
        messages_json={"items": []},
        metadata_json={**analysis["metadata"], "kb_references": analysis["kb_references"]},
    )
    db.add(inv)
    await db.flush()

    refs: list[AIEvidenceReference] = []
    for ev_item in analysis["evidence"]:
        ref = AIEvidenceReference(
            investigation_id=inv.id,
            evidence_code=ev_item["evidence_code"],
            source_table=ev_item["source_table"],
            source_id=ev_item["source_id"],
            excerpt=ev_item["excerpt"],
            epistemic_level=ev_item["epistemic_level"],
        )
        db.add(ref)
        refs.append(ref)

    db.add(
        AuditLog(
            organization_id=user.organization_id,
            actor_user_id=user.id,
            actor_email=user.email,
            action="ai_investigation.created",
            resource_type="ai_investigation",
            resource_id=inv.id,
            details_json={"incident_id": inc.id, "provider": inv.provider, "evidence_count": len(refs)},
        )
    )
    await db.commit()
    return _serialize_investigation(inv, refs)


@router.get("/investigations/{investigation_id}")
async def get_investigation(
    investigation_id: str,
    user: User = Depends(require_permissions("investigations:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    inv = (
        await db.execute(
            select(AIInvestigation).where(AIInvestigation.id == investigation_id, AIInvestigation.organization_id == user.organization_id)
        )
    ).scalar_one_or_none()
    if not inv:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")
    refs = (await db.execute(select(AIEvidenceReference).where(AIEvidenceReference.investigation_id == inv.id))).scalars().all()
    return _serialize_investigation(inv, list(refs))


@router.post("/investigations/{investigation_id}/ask")
async def ask_copilot(
    investigation_id: str,
    body: InvestigationAskRequest,
    user: User = Depends(require_permissions("investigations:write")),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    inv = (
        await db.execute(
            select(AIInvestigation).where(AIInvestigation.id == investigation_id, AIInvestigation.organization_id == user.organization_id)
        )
    ).scalar_one_or_none()
    if not inv:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")

    inc = (await db.execute(select(Incident).where(Incident.id == inv.incident_id, Incident.organization_id == user.organization_id))).scalar_one()
    rag_inputs = await _gather_incident_rag_inputs(db, user.organization_id, inc)
    analysis = await generate_investigation_analysis(settings=settings, question=body.question, **rag_inputs)

    msgs = list((inv.messages_json or {}).get("items", []))
    msgs.append(
        {
            "role": "analyst",
            "content": body.question,
            "epistemic_level": "analyst_conclusion",
        }
    )
    msgs.append(
        {
            "role": "copilot",
            "content": analysis["answer_text"],
            "epistemic_level": "ai_hypothesis",
            "provider": analysis["provider"],
            "model_name": analysis["model_name"],
            "prompt_version": analysis["prompt_version"],
            "citations": [e["evidence_code"] for e in analysis["evidence"]],
            "injection_guard_triggered": analysis["metadata"]["injection_guard_triggered"],
        }
    )
    inv.messages_json = {"items": msgs}
    db.add(
        AuditLog(
            organization_id=user.organization_id,
            actor_user_id=user.id,
            actor_email=user.email,
            action="ai_investigation.asked",
            resource_type="ai_investigation",
            resource_id=inv.id,
            details_json={"provider": analysis["provider"], "injection_guard": analysis["metadata"]["injection_guard_triggered"]},
        )
    )
    await db.commit()
    refs = (await db.execute(select(AIEvidenceReference).where(AIEvidenceReference.investigation_id == inv.id))).scalars().all()
    return _serialize_investigation(inv, list(refs))


@router.get("/attack-graph")
async def get_org_attack_graph(
    user: User = Depends(require_permissions("incidents:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    inc = (
        await db.execute(select(Incident).where(Incident.organization_id == user.organization_id).order_by(Incident.risk_score.desc()))
    ).scalars().first()
    if not inc:
        return {"nodes": [], "edges": [], "disclaimer": "No incidents in organization."}
    nodes = (await db.execute(select(AttackGraphNode).where(AttackGraphNode.incident_id == inc.id, AttackGraphNode.organization_id == user.organization_id))).scalars().all()
    edges = (await db.execute(select(AttackGraphEdge).where(AttackGraphEdge.incident_id == inc.id, AttackGraphEdge.organization_id == user.organization_id))).scalars().all()
    if not nodes:
        return await build_incident_attack_graph(db, user.organization_id, inc.id)
    return {
        "incident_id": inc.id,
        "nodes": [
            {"id": n.id, "node_key": n.node_key, "node_type": n.node_type, "label": n.label, "severity": n.severity, "epistemic_level": n.epistemic_level, "evidence_ref": n.evidence_ref, "metadata": n.metadata_json}
            for n in nodes
        ],
        "edges": [
            {"id": e.id, "source": e.source_node_id, "target": e.target_node_id, "relationship_type": e.relationship_type, "event_id": e.event_id, "observed_at": e.observed_at.isoformat(), "confidence": e.confidence, "epistemic_level": e.epistemic_level}
            for e in edges
        ],
        "disclaimer": "Relationships reflect collected evidence only; graph edges do not imply a confirmed attack chain without analyst review.",
    }


@router.get("/attack-graph/incident/{incident_id}")
async def get_incident_graph(
    incident_id: str,
    user: User = Depends(require_permissions("incidents:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    inc = (await db.execute(select(Incident).where(Incident.id == incident_id, Incident.organization_id == user.organization_id))).scalar_one_or_none()
    if not inc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    nodes = (await db.execute(select(AttackGraphNode).where(AttackGraphNode.incident_id == inc.id, AttackGraphNode.organization_id == user.organization_id))).scalars().all()
    edges = (await db.execute(select(AttackGraphEdge).where(AttackGraphEdge.incident_id == inc.id, AttackGraphEdge.organization_id == user.organization_id))).scalars().all()
    if not nodes:
        res = await build_incident_attack_graph(db, user.organization_id, inc.id)
        await db.commit()
        return res
    return {
        "incident_id": inc.id,
        "nodes": [
            {"id": n.id, "node_key": n.node_key, "node_type": n.node_type, "label": n.label, "severity": n.severity, "epistemic_level": n.epistemic_level, "evidence_ref": n.evidence_ref, "metadata": n.metadata_json}
            for n in nodes
        ],
        "edges": [
            {"id": e.id, "source": e.source_node_id, "target": e.target_node_id, "relationship_type": e.relationship_type, "event_id": e.event_id, "observed_at": e.observed_at.isoformat(), "confidence": e.confidence, "epistemic_level": e.epistemic_level}
            for e in edges
        ],
        "disclaimer": "Relationships reflect collected evidence only; graph edges do not imply a confirmed attack chain without analyst review.",
    }


@router.post("/attack-graph/build/{incident_id}")
async def rebuild_incident_graph(
    incident_id: str,
    user: User = Depends(require_permissions("incidents:write")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    inc = (await db.execute(select(Incident).where(Incident.id == incident_id, Incident.organization_id == user.organization_id))).scalar_one_or_none()
    if not inc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    res = await build_incident_attack_graph(db, user.organization_id, inc.id)
    await db.commit()
    return res
