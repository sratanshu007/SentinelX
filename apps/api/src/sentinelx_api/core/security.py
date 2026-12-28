from __future__ import annotations

import hmac
import secrets
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinelx_api.core.config import Settings, get_settings
from sentinelx_api.db.base import new_uuid, utcnow
from sentinelx_api.db.models import Role, RolePermission, Permission, User, UserSession
from sentinelx_api.db.session import get_db

_ph = PasswordHasher()

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "super_admin": {"*"},
    "org_admin": {
        "dashboard:read",
        "events:read",
        "events:ingest",
        "detections:read",
        "detections:write",
        "incidents:read",
        "incidents:write",
        "incidents:assign",
        "investigations:read",
        "investigations:write",
        "threat_intel:read",
        "threat_intel:write",
        "assets:read",
        "assets:write",
        "ml:read",
        "ml:train",
        "ml:promote",
        "playbooks:read",
        "playbooks:execute",
        "playbooks:approve",
        "reports:read",
        "reports:generate",
        "integrations:read",
        "integrations:write",
        "audit:read",
        "users:read",
        "users:write",
        "settings:read",
        "settings:write",
    },
    "soc_manager": {
        "dashboard:read",
        "events:read",
        "events:ingest",
        "detections:read",
        "detections:write",
        "incidents:read",
        "incidents:write",
        "incidents:assign",
        "investigations:read",
        "investigations:write",
        "threat_intel:read",
        "threat_intel:write",
        "assets:read",
        "assets:write",
        "ml:read",
        "ml:train",
        "ml:promote",
        "playbooks:read",
        "playbooks:execute",
        "playbooks:approve",
        "reports:read",
        "reports:generate",
        "integrations:read",
        "audit:read",
    },
    "security_analyst": {
        "dashboard:read",
        "events:read",
        "events:ingest",
        "detections:read",
        "incidents:read",
        "incidents:write",
        "incidents:assign",
        "investigations:read",
        "investigations:write",
        "threat_intel:read",
        "threat_intel:write",
        "assets:read",
        "ml:read",
        "playbooks:read",
        "playbooks:execute",
        "reports:read",
        "reports:generate",
    },
    "readonly_auditor": {
        "dashboard:read",
        "events:read",
        "detections:read",
        "incidents:read",
        "investigations:read",
        "threat_intel:read",
        "assets:read",
        "ml:read",
        "playbooks:read",
        "reports:read",
        "audit:read",
    },
}

ACCESS_COOKIE = "sx_access_token"
REFRESH_COOKIE = "sx_refresh_token"
CSRF_COOKIE = "sx_csrf_token"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _ph.verify(password_hash, password)
    except VerifyMismatchError:
        return False
    except Exception:
        return False


def create_token(
    subject: str,
    org_id: str,
    role_name: str,
    token_type: str,
    expires_delta: timedelta,
    settings: Settings,
    jti: str | None = None,
) -> tuple[str, str]:
    token_jti = jti or new_uuid()
    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub": subject,
        "org": org_id,
        "role": role_name,
        "type": token_type,
        "jti": token_jti,
        "iat": int(now.timestamp()),
        "exp": int((now + expires_delta).timestamp()),
    }
    encoded = jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    return encoded, token_jti


def decode_token(token: str, settings: Settings, expected_type: str) -> dict[str, Any]:
    try:
        payload = jwt.decode(token, settings.jwt_secret_key, algorithms=[settings.jwt_algorithm])
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token") from exc
    if payload.get("type") != expected_type:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token type")
    return payload


def set_auth_cookies(response: Response, access_token: str, refresh_token: str, csrf_token: str, settings: Settings) -> None:
    response.set_cookie(
        key=ACCESS_COOKIE,
        value=access_token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        max_age=settings.access_token_expire_minutes * 60,
        path="/",
    )
    response.set_cookie(
        key=REFRESH_COOKIE,
        value=refresh_token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        max_age=settings.refresh_token_expire_days * 86400,
        path="/api/v1/auth",
    )
    response.set_cookie(
        key=CSRF_COOKIE,
        value=csrf_token,
        httponly=False,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        max_age=settings.refresh_token_expire_days * 86400,
        path="/",
    )


def clear_auth_cookies(response: Response) -> None:
    response.delete_cookie(ACCESS_COOKIE, path="/")
    response.delete_cookie(REFRESH_COOKIE, path="/api/v1/auth")
    response.delete_cookie(CSRF_COOKIE, path="/")


def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)


class SlidingRateLimiter:
    """In-memory per-key sliding-window rate limiter (drop-in interface for Redis)."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str, limit: int, window_seconds: int) -> None:
        now = time.monotonic()
        q = self._hits[key]
        cutoff = now - window_seconds
        while q and q[0] < cutoff:
            q.popleft()
        if len(q) >= limit:
            raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Rate limit exceeded. Retry later.")
        q.append(now)

    def reset(self) -> None:
        self._hits.clear()


rate_limiter = SlidingRateLimiter()


def role_has_permission(role_name: str, required: str) -> bool:
    perms = ROLE_PERMISSIONS.get(role_name, set())
    return "*" in perms or required in perms


async def get_current_user(
    request: Request,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> User:
    auth_header = request.headers.get("Authorization", "")
    cookie_token = request.cookies.get(ACCESS_COOKIE)
    using_cookie = False
    token: str | None = None

    if auth_header.startswith("Bearer "):
        token = auth_header[7:].strip()
    elif cookie_token:
        token = cookie_token
        using_cookie = True

    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")

    if using_cookie and request.method not in SAFE_METHODS:
        csrf_cookie = request.cookies.get(CSRF_COOKIE, "")
        csrf_header = request.headers.get("X-CSRF-Token", "")
        if not csrf_cookie or not csrf_header or not hmac.compare_digest(csrf_cookie, csrf_header):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="CSRF verification failed")

    payload = decode_token(token, settings, expected_type="access")
    user_id = payload.get("sub")
    org_id = payload.get("org")
    if not user_id or not org_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Malformed access token")

    result = await db.execute(select(User).where(User.id == user_id, User.organization_id == org_id))
    user = result.scalar_one_or_none()
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User account disabled or missing")

    # Enforce active session check if session_id was supplied via refresh linkage
    sess_res = await db.execute(
        select(UserSession).where(
            UserSession.user_id == user.id,
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > utcnow(),
        )
    )
    if sess_res.first() is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired or revoked")

    return user


def require_permissions(*required: str) -> Callable[..., Any]:
    async def _dep(user: User = Depends(get_current_user)) -> User:
        role_name = user.role.name if user.role else ""
        for perm in required:
            if not role_has_permission(role_name, perm):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Insufficient permissions: missing {perm}",
                )
        return user

    return _dep


def effective_org_id(user: User, requested_org_id: str | None = None) -> str:
    if requested_org_id and requested_org_id != user.organization_id:
        if user.role and user.role.name == "super_admin":
            return requested_org_id
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant access denied")
    return user.organization_id


def assert_tenant_record(user: User, record_org_id: str) -> None:
    if user.role and user.role.name == "super_admin":
        return
    if record_org_id != user.organization_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found")


async def sync_roles_and_permissions(db: AsyncSession) -> dict[str, Role]:
    existing_perms = {p.code: p for p in (await db.execute(select(Permission))).scalars().all()}
    all_codes = sorted({code for perms in ROLE_PERMISSIONS.values() for code in perms if code != "*"})
    for code in all_codes:
        if code not in existing_perms:
            p = Permission(code=code, description=f"Permission to {code.replace(':', ' ')}")
            db.add(p)
            existing_perms[code] = p
    await db.flush()

    existing_roles = {r.name: r for r in (await db.execute(select(Role))).scalars().all()}
    for rname, perms in ROLE_PERMISSIONS.items():
        role = existing_roles.get(rname)
        if not role:
            role = Role(name=rname, description=f"System role: {rname}", is_system=True)
            db.add(role)
            await db.flush()
            existing_roles[rname] = role
        target_codes = all_codes if "*" in perms else sorted(perms)
        existing_links = set(
            (await db.execute(select(RolePermission.permission_id).where(RolePermission.role_id == role.id))).scalars().all()
        )
        for code in target_codes:
            pid = existing_perms[code].id
            if pid not in existing_links:
                db.add(RolePermission(role_id=role.id, permission_id=pid))
    await db.flush()
    return existing_roles
