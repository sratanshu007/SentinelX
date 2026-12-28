from __future__ import annotations

import asyncio
from collections import defaultdict
from typing import Any

from fastapi import WebSocket


class OrgWebSocketManager:
    """Tenant-scoped WebSocket broadcast hub for live SOC monitoring."""

    def __init__(self) -> None:
        self._connections: dict[str, set[WebSocket]] = defaultdict(set)
        self._lock = asyncio.Lock()

    async def connect(self, org_id: str, ws: WebSocket) -> None:
        await ws.accept()
        async with self._lock:
            self._connections[org_id].add(ws)

    async def disconnect(self, org_id: str, ws: WebSocket) -> None:
        async with self._lock:
            self._connections[org_id].discard(ws)

    async def broadcast_org(self, org_id: str, payload: dict[str, Any]) -> None:
        async with self._lock:
            targets = list(self._connections.get(org_id, set()))
        stale: list[WebSocket] = []
        for ws in targets:
            try:
                await ws.send_json(payload)
            except Exception:
                stale.append(ws)
        if stale:
            async with self._lock:
                for ws in stale:
                    self._connections[org_id].discard(ws)


ws_manager = OrgWebSocketManager()
