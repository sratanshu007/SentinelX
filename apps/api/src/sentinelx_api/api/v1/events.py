from __future__ import annotations

import asyncio
import csv
import hashlib
import hmac
import io
import json
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, WebSocket, WebSocketDisconnect, status
from fastapi.responses import Response, StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinelx_api.core.config import Settings, get_settings
from sentinelx_api.core.security import ACCESS_COOKIE, decode_token, effective_org_id, rate_limiter, require_permissions
from sentinelx_api.db.base import utcnow
from sentinelx_api.db.models import DeadLetterEvent, SecurityEvent, User
from sentinelx_api.db.session import get_db
from sentinelx_api.schemas.common import BatchIngestRequest, EventIngestRequest
from sentinelx_api.services.ingestion_service import ingest_raw_batch, ingest_single_event
from sentinelx_api.services.websocket_manager import ws_manager

router = APIRouter(tags=["Events"])


def _serialize_event(e: SecurityEvent) -> dict[str, Any]:
    return {
        "id": e.id,
        "organization_id": e.organization_id,
        "asset_id": e.asset_id,
        "event_timestamp": e.event_timestamp.isoformat(),
        "source": e.source,
        "event_type": e.event_type,
        "source_ip": e.source_ip,
        "destination_ip": e.destination_ip,
        "source_port": e.source_port,
        "destination_port": e.destination_port,
        "protocol": e.protocol,
        "asset_name": e.asset_name,
        "username": e.username,
        "severity": e.severity,
        "detection_method": e.detection_method,
        "confidence": e.confidence,
        "status": e.status,
        "epistemic_level": e.epistemic_level,
        "geo_country": e.geo_country,
        "geo_city": e.geo_city,
        "bytes_in": e.bytes_in,
        "bytes_out": e.bytes_out,
        "is_synthetic": e.is_synthetic,
        "normalized_payload": e.normalized_payload,
        "raw_excerpt": e.raw_excerpt,
    }


@router.get("/events")
async def list_events(
    search: str | None = Query(None),
    severity: str | None = Query(None),
    source: str | None = Query(None),
    hours: int = Query(168, ge=1, le=2160),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    user: User = Depends(require_permissions("events:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    since = utcnow() - timedelta(hours=hours)
    stmt = select(SecurityEvent).where(
        SecurityEvent.organization_id == user.organization_id,
        SecurityEvent.event_timestamp >= since,
    )
    if severity:
        stmt = stmt.where(SecurityEvent.severity == severity.lower())
    if source:
        stmt = stmt.where(SecurityEvent.source == source.lower())
    if search:
        term = f"%{search.strip()}%"
        stmt = stmt.where(
            SecurityEvent.event_type.ilike(term)
            | SecurityEvent.source_ip.ilike(term)
            | SecurityEvent.destination_ip.ilike(term)
            | SecurityEvent.asset_name.ilike(term)
            | SecurityEvent.username.ilike(term)
        )

    total = int((await db.execute(select(func.count()).select_from(stmt.subquery()))).scalar_one() or 0)
    rows = (
        await db.execute(
            stmt.order_by(SecurityEvent.event_timestamp.desc()).offset((page - 1) * page_size).limit(page_size)
        )
    ).scalars().all()
    return {"items": [_serialize_event(r) for r in rows], "total": total, "page": page, "page_size": page_size}


@router.get("/events/dlq")
async def list_dlq(
    user: User = Depends(require_permissions("events:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rows = (
        await db.execute(
            select(DeadLetterEvent)
            .where(DeadLetterEvent.organization_id == user.organization_id)
            .order_by(DeadLetterEvent.created_at.desc())
            .limit(100)
        )
    ).scalars().all()
    return {
        "items": [
            {
                "id": d.id,
                "source": d.source,
                "error_reason": d.error_reason,
                "raw_payload": d.raw_payload,
                "status": d.status,
                "created_at": d.created_at.isoformat(),
            }
            for d in rows
        ]
    }


@router.get("/events/export")
async def export_events_csv(
    severity: str | None = Query(None),
    user: User = Depends(require_permissions("events:read")),
    db: AsyncSession = Depends(get_db),
) -> Response:
    stmt = select(SecurityEvent).where(SecurityEvent.organization_id == user.organization_id)
    if severity:
        stmt = stmt.where(SecurityEvent.severity == severity.lower())
    rows = (await db.execute(stmt.order_by(SecurityEvent.event_timestamp.desc()).limit(1000))).scalars().all()

    buf = io.StringIO()
    cols = ["id", "event_timestamp", "source", "event_type", "source_ip", "destination_ip", "destination_port", "protocol", "asset_name", "username", "severity", "confidence", "status"]
    w = csv.DictWriter(buf, fieldnames=cols)
    w.writeheader()
    for r in rows:
        w.writerow(
            {
                "id": r.id,
                "event_timestamp": r.event_timestamp.isoformat(),
                "source": r.source,
                "event_type": r.event_type,
                "source_ip": r.source_ip or "",
                "destination_ip": r.destination_ip or "",
                "destination_port": r.destination_port or "",
                "protocol": r.protocol or "",
                "asset_name": r.asset_name or "",
                "username": r.username or "",
                "severity": r.severity,
                "confidence": r.confidence,
                "status": r.status,
            }
        )
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=sentinelx-security-events.csv"},
    )


@router.get("/events/stream")
async def stream_events_sse(
    user: User = Depends(require_permissions("events:read")),
    db: AsyncSession = Depends(get_db),
) -> StreamingResponse:
    async def gen():
        rows = (
            await db.execute(
                select(SecurityEvent)
                .where(SecurityEvent.organization_id == user.organization_id)
                .order_by(SecurityEvent.event_timestamp.desc())
                .limit(10)
            )
        ).scalars().all()
        for r in rows:
            yield f"data: {json.dumps(_serialize_event(r))}\n\n"
            await asyncio.sleep(0.01)

    return StreamingResponse(gen(), media_type="text/event-stream")


@router.get("/events/{event_id}")
async def get_event_detail(
    event_id: str,
    user: User = Depends(require_permissions("events:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ev = (
        await db.execute(
            select(SecurityEvent).where(SecurityEvent.id == event_id, SecurityEvent.organization_id == user.organization_id)
        )
    ).scalar_one_or_none()
    if not ev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Security event not found")
    return _serialize_event(ev)


@router.post("/events/ingest", status_code=status.HTTP_201_CREATED)
async def ingest_event(
    body: EventIngestRequest,
    request: Request,
    org_id: str | None = Query(None),
    user: User = Depends(require_permissions("events:ingest")),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    rate_limiter.check(f"ingest:{user.organization_id}", limit=300, window_seconds=60)
    if settings.ingest_hmac_secret:
        sig = request.headers.get("X-SentinelX-Signature", "")
        raw_body = await request.body()
        expected = hmac.new(settings.ingest_hmac_secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        if not sig or not hmac.compare_digest(sig, expected):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid ingestion HMAC signature")
    target_org = effective_org_id(user, org_id)
    return await ingest_single_event(db, target_org, body, settings, actor_email=user.email)


@router.post("/events/ingest/batch", status_code=status.HTTP_201_CREATED)
async def ingest_event_batch(
    body: BatchIngestRequest,
    user: User = Depends(require_permissions("events:ingest")),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    rate_limiter.check(f"ingest:{user.organization_id}", limit=120, window_seconds=60)
    if body.raw_lines:
        return await ingest_raw_batch(db, user.organization_id, body.format, body.raw_lines, settings, actor_email=user.email)
    if body.events:
        res = []
        for ev in body.events:
            res.append(await ingest_single_event(db, user.organization_id, ev, settings, actor_email=user.email))
        return {"ingested": sum(1 for r in res if r["status"] == "ingested"), "duplicates": sum(1 for r in res if r["status"] == "duplicate"), "dlq_failed": 0, "results": res}
    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Provide either events or raw_lines")


@router.websocket("/ws/events")
async def events_websocket(ws: WebSocket, settings: Settings = Depends(get_settings)) -> None:
    token = ws.query_params.get("token") or ws.cookies.get(ACCESS_COOKIE)
    if not token:
        await ws.close(code=4401)
        return
    try:
        payload = decode_token(token, settings, expected_type="access")
        org_id = str(payload["org"])
    except Exception:
        await ws.close(code=4401)
        return

    await ws_manager.connect(org_id, ws)
    try:
        await ws.send_json({"type": "connected", "organization_id": org_id})
        while True:
            msg = await ws.receive_text()
            if msg == "ping":
                await ws.send_json({"type": "pong"})
    except WebSocketDisconnect:
        await ws_manager.disconnect(org_id, ws)
