from fastapi import APIRouter

from sentinelx_api.api.v1 import auth, dashboard, detections, events, governance, incidents, investigations, operations

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(auth.router)
api_router.include_router(dashboard.router)
api_router.include_router(events.router)
api_router.include_router(detections.router)
api_router.include_router(incidents.router)
api_router.include_router(investigations.router)
api_router.include_router(operations.router)
api_router.include_router(governance.router)
