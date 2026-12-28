from __future__ import annotations

import hashlib
import secrets
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinelx_api.core.config import Settings, get_settings
from sentinelx_api.core.security import (
    ROLE_PERMISSIONS,
    REFRESH_COOKIE,
    clear_auth_cookies,
    create_token,
    decode_token,
    get_current_user,
    hash_password,
    new_csrf_token,
    rate_limiter,
    set_auth_cookies,
    verify_password,
)
from sentinelx_api.db.base import utcnow
from sentinelx_api.db.models import AuditLog, User, UserSession
from sentinelx_api.db.session import get_db
from sentinelx_api.schemas.common import (
    AuthTokenResponse,
    LoginRequest,
    PasswordResetConfirm,
    PasswordResetRequest,
    UserPublic,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _to_public_user(user: User) -> UserPublic:
    role_name = user.role.name if user.role else "readonly_auditor"
    raw_perms = ROLE_PERMISSIONS.get(role_name, set())
    if "*" in raw_perms:
        perms = sorted({p for pset in ROLE_PERMISSIONS.values() for p in pset if p != "*"})
    else:
        perms = sorted(raw_perms)
    return UserPublic(
        id=user.id,
        organization_id=user.organization_id,
        organization_name=user.organization.name if user.organization else "SentinelX",
        email=user.email,
        full_name=user.full_name,
        role=role_name,
        permissions=perms,
        is_active=user.is_active,
        mfa_enabled=user.mfa_enabled,
        last_login_at=user.last_login_at,
    )


@router.post("/login", response_model=AuthTokenResponse)
async def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthTokenResponse:
    client_ip = request.client.host if request.client else "unknown"
    rate_limiter.check(f"login:{client_ip}", limit=30, window_seconds=60)

    user = (await db.execute(select(User).where(User.email == body.email.lower().strip()))).scalar_one_or_none()
    now = utcnow()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")

    if user.locked_until:
        locked_until = user.locked_until if user.locked_until.tzinfo else user.locked_until.replace(tzinfo=now.tzinfo)
        if locked_until > now:
            db.add(
                AuditLog(
                    organization_id=user.organization_id,
                    actor_user_id=user.id,
                    actor_email=user.email,
                    action="auth.login.locked",
                    resource_type="user",
                    resource_id=user.id,
                    outcome="blocked",
                    ip_address=client_ip,
                )
            )
            await db.commit()
            raise HTTPException(status_code=status.HTTP_423_LOCKED, detail="Account temporarily locked due to repeated failed attempts")

    if not user.is_active or not verify_password(body.password, user.password_hash):
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= settings.auth_max_failed_attempts:
            user.locked_until = now + timedelta(minutes=settings.auth_lockout_minutes)
        db.add(
            AuditLog(
                organization_id=user.organization_id,
                actor_user_id=user.id,
                actor_email=user.email,
                action="auth.login.failed",
                resource_type="user",
                resource_id=user.id,
                outcome="failed",
                ip_address=client_ip,
                details_json={"failed_attempts": user.failed_login_attempts},
            )
        )
        await db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")

    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now

    role_name = user.role.name if user.role else "readonly_auditor"
    access_token, _ = create_token(
        user.id, user.organization_id, role_name, "access", timedelta(minutes=settings.access_token_expire_minutes), settings
    )
    refresh_token, refresh_jti = create_token(
        user.id, user.organization_id, role_name, "refresh", timedelta(days=settings.refresh_token_expire_days), settings
    )
    csrf_token = new_csrf_token()

    db.add(
        UserSession(
            organization_id=user.organization_id,
            user_id=user.id,
            refresh_token_jti=refresh_jti,
            ip_address=client_ip,
            user_agent=(request.headers.get("User-Agent") or "")[:250],
            expires_at=now + timedelta(days=settings.refresh_token_expire_days),
        )
    )
    db.add(
        AuditLog(
            organization_id=user.organization_id,
            actor_user_id=user.id,
            actor_email=user.email,
            action="auth.login.success",
            resource_type="user_session",
            resource_id=refresh_jti,
            outcome="success",
            ip_address=client_ip,
        )
    )
    await db.commit()

    set_auth_cookies(response, access_token, refresh_token, csrf_token, settings)
    return AuthTokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        csrf_token=csrf_token,
        user=_to_public_user(user),
    )


@router.post("/refresh", response_model=AuthTokenResponse)
async def refresh_session(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthTokenResponse:
    raw = request.cookies.get(REFRESH_COOKIE)
    if not raw:
        auth_h = request.headers.get("Authorization", "")
        if auth_h.startswith("Bearer "):
            raw = auth_h[7:].strip()
    if not raw:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token missing")

    payload = decode_token(raw, settings, expected_type="refresh")
    jti = payload.get("jti")
    user_id = payload.get("sub")
    sess = (await db.execute(select(UserSession).where(UserSession.refresh_token_jti == jti, UserSession.user_id == user_id))).scalar_one_or_none()
    now = utcnow()
    exp = sess.expires_at.replace(tzinfo=now.tzinfo) if (sess and sess.expires_at.tzinfo is None) else (sess.expires_at if sess else now)
    if not sess or sess.revoked_at is not None or exp <= now:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired or revoked")

    user = (await db.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Account inactive")

    # Rotate refresh token
    sess.revoked_at = now
    role_name = user.role.name if user.role else "readonly_auditor"
    access_token, _ = create_token(
        user.id, user.organization_id, role_name, "access", timedelta(minutes=settings.access_token_expire_minutes), settings
    )
    refresh_token, new_jti = create_token(
        user.id, user.organization_id, role_name, "refresh", timedelta(days=settings.refresh_token_expire_days), settings
    )
    csrf_token = new_csrf_token()
    db.add(
        UserSession(
            organization_id=user.organization_id,
            user_id=user.id,
            refresh_token_jti=new_jti,
            ip_address=request.client.host if request.client else "unknown",
            expires_at=now + timedelta(days=settings.refresh_token_expire_days),
        )
    )
    await db.commit()
    set_auth_cookies(response, access_token, refresh_token, csrf_token, settings)
    return AuthTokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        csrf_token=csrf_token,
        user=_to_public_user(user),
    )


@router.post("/logout")
async def logout(
    request: Request,
    response: Response,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, str]:
    now = utcnow()
    sessions = (await db.execute(select(UserSession).where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None)))).scalars().all()
    for s in sessions:
        s.revoked_at = now
    db.add(
        AuditLog(
            organization_id=user.organization_id,
            actor_user_id=user.id,
            actor_email=user.email,
            action="auth.logout",
            resource_type="user_session",
            outcome="success",
            ip_address=request.client.host if request.client else "unknown",
        )
    )
    await db.commit()
    clear_auth_cookies(response)
    return {"status": "logged_out"}


@router.get("/me", response_model=UserPublic)
async def me(user: User = Depends(get_current_user)) -> UserPublic:
    return _to_public_user(user)


@router.post("/password-reset-request")
async def request_password_reset(body: PasswordResetRequest, db: AsyncSession = Depends(get_db)) -> dict[str, str]:
    user = (await db.execute(select(User).where(User.email == body.email.lower().strip()))).scalar_one_or_none()
    if user:
        raw_token = secrets.token_urlsafe(32)
        user.reset_token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        user.reset_token_expires_at = utcnow() + timedelta(minutes=30)
        db.add(
            AuditLog(
                organization_id=user.organization_id,
                actor_user_id=user.id,
                actor_email=user.email,
                action="auth.password_reset.requested",
                resource_type="user",
                resource_id=user.id,
                outcome="success",
            )
        )
        await db.commit()
    # Always return generic non-enumerating confirmation
    return {"message": "If an account exists for that email, reset instructions have been dispatched."}


@router.post("/password-reset-confirm")
async def confirm_password_reset(body: PasswordResetConfirm, db: AsyncSession = Depends(get_db)) -> dict[str, str]:
    token_hash = hashlib.sha256(body.token.encode("utf-8")).hexdigest()
    now = utcnow()
    user = (await db.execute(select(User).where(User.reset_token_hash == token_hash))).scalar_one_or_none()
    exp = user.reset_token_expires_at if (user and user.reset_token_expires_at) else None
    if exp and exp.tzinfo is None:
        exp = exp.replace(tzinfo=now.tzinfo)
    if not user or not exp or exp <= now:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired password reset token")

    user.password_hash = hash_password(body.new_password)
    user.reset_token_hash = None
    user.reset_token_expires_at = None
    user.failed_login_attempts = 0
    user.locked_until = None
    db.add(
        AuditLog(
            organization_id=user.organization_id,
            actor_user_id=user.id,
            actor_email=user.email,
            action="auth.password_reset.completed",
            resource_type="user",
            resource_id=user.id,
            outcome="success",
        )
    )
    await db.commit()
    return {"status": "password_updated"}
