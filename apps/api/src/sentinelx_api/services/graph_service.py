from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinelx_api.db.models import (
    Asset,
    AttackGraphEdge,
    AttackGraphNode,
    Incident,
    IncidentEvent,
    SecurityEvent,
)


async def build_incident_attack_graph(db: AsyncSession, org_id: str, incident_id: str) -> dict[str, Any]:
    """
    Constructs an evidence-backed graph strictly from persisted Incident and SecurityEvent rows.
    Never infers uncollected hops or marks paths as confirmed attack chains automatically.
    """
    inc_res = await db.execute(select(Incident).where(Incident.id == incident_id, Incident.organization_id == org_id))
    incident = inc_res.scalar_one_or_none()
    if not incident:
        return {"nodes": [], "edges": [], "disclaimer": "Incident not found"}

    # Clear prior snapshot for clean deterministic rebuild from stored evidence
    existing_edges = (await db.execute(select(AttackGraphEdge).where(AttackGraphEdge.incident_id == incident_id, AttackGraphEdge.organization_id == org_id))).scalars().all()
    for e in existing_edges:
        await db.delete(e)
    existing_nodes = (await db.execute(select(AttackGraphNode).where(AttackGraphNode.incident_id == incident_id, AttackGraphNode.organization_id == org_id))).scalars().all()
    for n in existing_nodes:
        await db.delete(n)
    await db.flush()

    nodes_by_key: dict[str, AttackGraphNode] = {}

    async def ensure_node(node_key: str, node_type: str, label: str, severity: str, epistemic: str, evidence_ref: str | None, meta: dict[str, Any]) -> AttackGraphNode:
        if node_key in nodes_by_key:
            return nodes_by_key[node_key]
        node = AttackGraphNode(
            organization_id=org_id,
            incident_id=incident_id,
            node_key=node_key,
            node_type=node_type,
            label=label,
            severity=severity,
            epistemic_level=epistemic,
            evidence_ref=evidence_ref,
            metadata_json=meta,
        )
        db.add(node)
        await db.flush()
        nodes_by_key[node_key] = node
        return node

    inc_node = await ensure_node(
        f"inc:{incident.id}",
        "incident",
        incident.title,
        incident.severity,
        incident.epistemic_level,
        incident.id,
        {"status": incident.status, "risk_score": incident.risk_score},
    )

    ev_rows = (
        await db.execute(
            select(SecurityEvent)
            .join(IncidentEvent, IncidentEvent.event_id == SecurityEvent.id)
            .where(IncidentEvent.incident_id == incident_id, SecurityEvent.organization_id == org_id)
            .order_by(SecurityEvent.event_timestamp.asc())
        )
    ).scalars().all()

    edges: list[AttackGraphEdge] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def add_edge(src_id: str, dst_id: str, rel: str, ev: SecurityEvent | None, conf: float = 1.0) -> None:
        sig = (src_id, dst_id, rel)
        if sig in seen_edges:
            return
        seen_edges.add(sig)
        edge = AttackGraphEdge(
            organization_id=org_id,
            incident_id=incident_id,
            source_node_id=src_id,
            target_node_id=dst_id,
            relationship_type=rel,
            event_id=ev.id if ev else None,
            observed_at=ev.event_timestamp if ev else incident.created_at,
            confidence=conf,
            epistemic_level="observed_fact" if ev else incident.epistemic_level,
        )
        db.add(edge)
        edges.append(edge)

    for ev in ev_rows:
        ev_node = await ensure_node(
            f"evt:{ev.id}",
            "event",
            f"{ev.event_type} ({ev.source})",
            ev.severity,
            ev.epistemic_level,
            ev.id,
            {"timestamp": ev.event_timestamp.isoformat(), "protocol": ev.protocol},
        )
        add_edge(ev_node.id, inc_node.id, "associated_with_incident", ev, ev.confidence)

        src_node = None
        if ev.source_ip:
            src_node = await ensure_node(f"ip:{ev.source_ip}", "ip", ev.source_ip, ev.severity, "observed_fact", ev.id, {"role": "source_ip"})
            add_edge(src_node.id, ev_node.id, "triggered_event", ev, 1.0)

        dst_node = None
        if ev.destination_ip:
            dst_node = await ensure_node(f"ip:{ev.destination_ip}", "ip", ev.destination_ip, "low", "observed_fact", ev.id, {"role": "destination_ip", "port": ev.destination_port})
            if src_node:
                add_edge(src_node.id, dst_node.id, "communicated_with", ev, 1.0)

        if ev.asset_name:
            host_node = await ensure_node(f"host:{ev.asset_name}", "host", ev.asset_name, ev.severity, "observed_fact", ev.id, {"asset_id": ev.asset_id})
            add_edge(ev_node.id, host_node.id, "belongs_to_asset", ev, 1.0)
            if ev.username:
                usr_node = await ensure_node(f"user:{ev.username}", "user", ev.username, ev.severity, "observed_fact", ev.id, {})
                add_edge(usr_node.id, host_node.id, "authenticated_to", ev, 1.0)

        domain = (ev.normalized_payload or {}).get("domain") or (ev.normalized_payload or {}).get("query")
        if domain and src_node:
            dom_node = await ensure_node(f"domain:{str(domain)[:120]}", "domain", str(domain)[:120], ev.severity, "observed_fact", ev.id, {})
            add_edge(src_node.id, dom_node.id, "resolved_domain", ev, 1.0)

        proc = (ev.normalized_payload or {}).get("process")
        if proc:
            proc_node = await ensure_node(f"proc:{str(proc)[:120]}", "process", str(proc)[:120], "medium", "observed_fact", ev.id, {})
            add_edge(proc_node.id, ev_node.id, "triggered_event", ev, 1.0)

    if incident.primary_asset_id:
        asset_res = await db.execute(select(Asset).where(Asset.id == incident.primary_asset_id, Asset.organization_id == org_id))
        asset = asset_res.scalar_one_or_none()
        if asset:
            a_node = await ensure_node(f"host:{asset.hostname}", "endpoint", asset.hostname, asset.criticality, "observed_fact", asset.id, {"ip": asset.ip_address})
            add_edge(a_node.id, inc_node.id, "belongs_to_asset", None, 1.0)

    await db.flush()
    return {
        "incident_id": incident_id,
        "nodes": [
            {
                "id": n.id,
                "node_key": n.node_key,
                "node_type": n.node_type,
                "label": n.label,
                "severity": n.severity,
                "epistemic_level": n.epistemic_level,
                "evidence_ref": n.evidence_ref,
                "metadata": n.metadata_json,
            }
            for n in nodes_by_key.values()
        ],
        "edges": [
            {
                "id": e.id,
                "source": e.source_node_id,
                "target": e.target_node_id,
                "relationship_type": e.relationship_type,
                "event_id": e.event_id,
                "observed_at": e.observed_at.isoformat(),
                "confidence": e.confidence,
                "epistemic_level": e.epistemic_level,
            }
            for e in edges
        ],
        "disclaimer": "Relationships reflect collected evidence only; graph edges do not imply a confirmed attack chain without analyst review.",
    }
