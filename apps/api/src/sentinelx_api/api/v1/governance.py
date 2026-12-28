from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinelx_api.core.config import Settings, get_settings
from sentinelx_api.core.security import hash_password, require_permissions
from sentinelx_api.db.base import utcnow
from sentinelx_api.db.models import (
    Approval,
    Asset,
    AuditLog,
    Incident,
    Integration,
    MLModel,
    MLModelVersion,
    Notification,
    Organization,
    Playbook,
    PlaybookExecution,
    ReportRecord,
    Role,
    SecurityEvent,
    User,
)
from sentinelx_api.db.session import get_db
from sentinelx_api.schemas.common import (
    ApprovalDecisionRequest,
    IntegrationUpdateRequest,
    PlaybookExecuteRequest,
    ReportGenerateRequest,
    SettingsUpdateRequest,
    UserCreateRequest,
    UserUpdateRequest,
)
from sentinelx_api.services.report_service import write_report_artifact

router = APIRouter(tags=["Playbooks, Reports & Governance"])


@router.get("/playbooks")
async def list_playbooks(
    user: User = Depends(require_permissions("playbooks:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rows = (await db.execute(select(Playbook).where(Playbook.organization_id == user.organization_id).order_by(Playbook.name.asc()))).scalars().all()
    return {
        "items": [
            {
                "id": p.id,
                "playbook_key": p.playbook_key,
                "name": p.name,
                "description": p.description,
                "requires_approval": p.requires_approval,
                "is_destructive": p.is_destructive,
                "dry_run_default": p.dry_run_default,
                "enabled": p.enabled,
                "steps": p.steps_json.get("steps", []),
                "rollback_instructions": p.rollback_instructions,
            }
            for p in rows
        ]
    }


@router.get("/playbooks/executions")
async def list_executions(
    user: User = Depends(require_permissions("playbooks:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rows = (
        await db.execute(select(PlaybookExecution).where(PlaybookExecution.organization_id == user.organization_id).order_by(PlaybookExecution.created_at.desc()).limit(100))
    ).scalars().all()
    return {
        "items": [
            {
                "id": e.id,
                "playbook_id": e.playbook_id,
                "incident_id": e.incident_id,
                "dry_run": e.dry_run,
                "status": e.status,
                "result": e.result_json,
                "created_at": e.created_at.isoformat(),
            }
            for e in rows
        ]
    }


@router.post("/playbooks/{playbook_id}/execute", status_code=status.HTTP_201_CREATED)
async def execute_playbook(
    playbook_id: str,
    body: PlaybookExecuteRequest,
    user: User = Depends(require_permissions("playbooks:execute")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    pb = (await db.execute(select(Playbook).where(Playbook.id == playbook_id, Playbook.organization_id == user.organization_id))).scalar_one_or_none()
    if not pb:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Playbook not found")

    if body.incident_id:
        inc = (await db.execute(select(Incident).where(Incident.id == body.incident_id, Incident.organization_id == user.organization_id))).scalar_one_or_none()
        if not inc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")

    # Safety rule: destructive or approval-required playbooks CANNOT run live directly without human approval
    needs_approval = pb.requires_approval or pb.is_destructive
    if not body.dry_run and needs_approval:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Safety gate: approval-required or destructive playbooks must start in dry-run / approval queue and receive human sign-off first.",
        )

    exec_status = "pending_approval" if needs_approval else "dry_run_completed" if body.dry_run else "executed"
    exe = PlaybookExecution(
        organization_id=user.organization_id,
        playbook_id=pb.id,
        incident_id=body.incident_id,
        requested_by_id=user.id,
        dry_run=True if needs_approval else body.dry_run,
        status=exec_status,
        result_json={
            "mode": "dry_run" if (needs_approval or body.dry_run) else "executed",
            "steps_evaluated": pb.steps_json.get("steps", []),
            "rollback_instructions": pb.rollback_instructions,
        },
    )
    db.add(exe)
    await db.flush()

    approval_id = None
    if needs_approval:
        app_row = Approval(
            organization_id=user.organization_id,
            execution_id=exe.id,
            requested_by_id=user.id,
            decision="pending",
            justification=body.justification or f"Approval requested for {pb.name}",
        )
        db.add(app_row)
        await db.flush()
        approval_id = app_row.id

    db.add(AuditLog(organization_id=user.organization_id, actor_user_id=user.id, actor_email=user.email, action="playbook.execution.requested", resource_type="playbook_execution", resource_id=exe.id, details_json={"playbook_key": pb.playbook_key, "dry_run": exe.dry_run, "status": exe.status}))
    await db.commit()
    return {"execution_id": exe.id, "approval_id": approval_id, "status": exe.status, "dry_run": exe.dry_run}


@router.get("/approvals")
async def list_approvals(
    user: User = Depends(require_permissions("playbooks:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rows = (
        await db.execute(
            select(Approval, PlaybookExecution, Playbook)
            .join(PlaybookExecution, Approval.execution_id == PlaybookExecution.id)
            .join(Playbook, PlaybookExecution.playbook_id == Playbook.id)
            .where(Approval.organization_id == user.organization_id)
            .order_by(Approval.created_at.desc())
        )
    ).all()
    return {
        "items": [
            {
                "id": a.id,
                "execution_id": ex.id,
                "playbook_name": pb.name,
                "is_destructive": pb.is_destructive,
                "incident_id": ex.incident_id,
                "decision": a.decision,
                "justification": a.justification,
                "rollback_instructions": pb.rollback_instructions,
                "created_at": a.created_at.isoformat(),
                "decided_at": a.decided_at.isoformat() if a.decided_at else None,
            }
            for a, ex, pb in rows
        ]
    }


@router.post("/approvals/{approval_id}/decide")
async def decide_approval(
    approval_id: str,
    body: ApprovalDecisionRequest,
    user: User = Depends(require_permissions("playbooks:approve")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    app_row = (await db.execute(select(Approval).where(Approval.id == approval_id, Approval.organization_id == user.organization_id))).scalar_one_or_none()
    if not app_row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval request not found")
    exe = (await db.execute(select(PlaybookExecution).where(PlaybookExecution.id == app_row.execution_id))).scalar_one()

    app_row.decision = body.decision
    app_row.decided_by_id = user.id
    app_row.justification = body.justification or app_row.justification
    app_row.decided_at = utcnow()
    exe.status = "executed" if body.decision == "approved" else "rejected"
    if body.decision == "approved":
        exe.dry_run = False

    db.add(AuditLog(organization_id=user.organization_id, actor_user_id=user.id, actor_email=user.email, action=f"playbook.approval.{body.decision}", resource_type="approval", resource_id=app_row.id, details_json={"execution_id": exe.id}))
    await db.commit()
    return {"approval_id": app_row.id, "decision": app_row.decision, "execution_status": exe.status}


@router.get("/reports")
async def list_reports(
    user: User = Depends(require_permissions("reports:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rows = (await db.execute(select(ReportRecord).where(ReportRecord.organization_id == user.organization_id).order_by(ReportRecord.created_at.desc()))).scalars().all()
    return {
        "items": [
            {
                "id": r.id,
                "report_type": r.report_type,
                "title": r.title,
                "export_format": r.export_format,
                "schedule_cron": r.schedule_cron,
                "summary": r.summary_json,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.post("/reports/generate", status_code=status.HTTP_201_CREATED)
async def generate_report(
    body: ReportGenerateRequest,
    user: User = Depends(require_permissions("reports:generate")),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    events_count = len((await db.execute(select(SecurityEvent.id).where(SecurityEvent.organization_id == user.organization_id))).scalars().all())
    incidents = (await db.execute(select(Incident).where(Incident.organization_id == user.organization_id).order_by(Incident.created_at.desc()))).scalars().all()
    assets = (await db.execute(select(Asset).where(Asset.organization_id == user.organization_id))).scalars().all()
    models = (
        await db.execute(select(MLModel, MLModelVersion).join(MLModelVersion, MLModel.id == MLModelVersion.model_id).where(MLModel.organization_id == user.organization_id))
    ).all()

    summary: dict[str, Any] = {
        "organization_id": user.organization_id,
        "window_days": body.days,
        "total_events": events_count,
        "total_incidents": len(incidents),
        "critical_incidents": sum(1 for i in incidents if i.severity == "critical"),
        "assets_monitored": len(assets),
        "analyst_attribution": user.email,
    }
    rows: list[dict[str, Any]] = []
    if body.report_type in {"daily_soc", "weekly_threat", "incident", "soc_kpi"}:
        rows = [
            {"id": i.id, "title": i.title, "severity": i.severity, "status": i.status, "risk_score": i.risk_score}
            for i in incidents[:30]
        ]
    elif body.report_type == "asset_risk":
        rows = [
            {"hostname": a.hostname, "ip_address": a.ip_address, "criticality": a.criticality, "risk_score": a.risk_score}
            for a in assets
        ]
    elif body.report_type == "model_performance":
        rows = [
            {"model": m.name, "algorithm": m.algorithm, "version": v.version, "roc_auc": v.metrics_json.get("roc_auc"), "f1": v.metrics_json.get("f1_score")}
            for m, v in models
        ]

    title_map = {
        "daily_soc": "Daily SOC Summary",
        "weekly_threat": "Weekly Threat Intelligence & Detection Report",
        "incident": "Incident Investigation Report",
        "asset_risk": "Asset & Endpoint Risk Posture Report",
        "model_performance": "ML Model Performance & Drift Report",
        "soc_kpi": "Security Operations KPI Report",
    }
    rec = ReportRecord(
        organization_id=user.organization_id,
        generated_by_id=user.id,
        report_type=body.report_type,
        title=title_map[body.report_type],
        export_format=body.export_format,
        schedule_cron=body.schedule_cron,
        summary_json=summary,
    )
    db.add(rec)
    await db.flush()
    rec.file_path = write_report_artifact(
        reports_dir=settings.reports_dir,
        report_id=rec.id,
        title=rec.title,
        report_type=rec.report_type,
        export_format=rec.export_format,
        author_email=user.email,
        summary=summary,
        rows=rows,
    )
    db.add(AuditLog(organization_id=user.organization_id, actor_user_id=user.id, actor_email=user.email, action="report.generated", resource_type="report", resource_id=rec.id, details_json={"type": rec.report_type, "format": rec.export_format}))
    await db.commit()
    return {"id": rec.id, "title": rec.title, "export_format": rec.export_format, "summary": rec.summary_json, "created_at": rec.created_at.isoformat()}


@router.get("/reports/{report_id}/download")
async def download_report(
    report_id: str,
    user: User = Depends(require_permissions("reports:read")),
    db: AsyncSession = Depends(get_db),
) -> FileResponse:
    rec = (await db.execute(select(ReportRecord).where(ReportRecord.id == report_id, ReportRecord.organization_id == user.organization_id))).scalar_one_or_none()
    if not rec or not rec.file_path or not Path(rec.file_path).is_file():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report artifact not found")
    media = "text/csv" if rec.export_format == "csv" else "application/pdf"
    return FileResponse(path=rec.file_path, media_type=media, filename=Path(rec.file_path).name)


@router.get("/integrations")
async def list_integrations(
    user: User = Depends(require_permissions("integrations:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rows = (await db.execute(select(Integration).where(Integration.organization_id == user.organization_id))).scalars().all()
    return {"items": [{"id": i.id, "integration_key": i.integration_key, "name": i.name, "category": i.category, "status": i.status, "enabled": i.enabled, "config": i.config_json} for i in rows]}


@router.patch("/integrations/{integration_id}")
async def update_integration(
    integration_id: str,
    body: IntegrationUpdateRequest,
    user: User = Depends(require_permissions("integrations:write")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    integ = (await db.execute(select(Integration).where(Integration.id == integration_id, Integration.organization_id == user.organization_id))).scalar_one_or_none()
    if not integ:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Integration not found")
    if body.enabled is not None:
        integ.enabled = body.enabled
        integ.status = "configured" if body.enabled else "disabled"
    if body.config_json is not None:
        # Never store raw secret keys cleanly exposed back; keep masked flag
        safe_cfg = {k: ("[SET]" if "key" in k.lower() or "secret" in k.lower() or "token" in k.lower() else v) for k, v in body.config_json.items()}
        integ.config_json = safe_cfg
    db.add(AuditLog(organization_id=user.organization_id, actor_user_id=user.id, actor_email=user.email, action="integration.updated", resource_type="integration", resource_id=integ.id))
    await db.commit()
    return {"id": integ.id, "enabled": integ.enabled, "status": integ.status}


@router.get("/notifications")
async def list_notifications(
    user: User = Depends(require_permissions("dashboard:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rows = (await db.execute(select(Notification).where(Notification.organization_id == user.organization_id).order_by(Notification.created_at.desc()).limit(30))).scalars().all()
    return {"items": [{"id": n.id, "severity": n.severity, "title": n.title, "message": n.message, "link_path": n.link_path, "is_read": n.is_read, "created_at": n.created_at.isoformat()} for n in rows]}


@router.post("/notifications/{notification_id}/read")
async def mark_notification_read(
    notification_id: str,
    user: User = Depends(require_permissions("dashboard:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    n = (await db.execute(select(Notification).where(Notification.id == notification_id, Notification.organization_id == user.organization_id))).scalar_one_or_none()
    if not n:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Notification not found")
    n.is_read = True
    await db.commit()
    return {"id": n.id, "is_read": True}


@router.get("/admin/users")
async def list_users(
    user: User = Depends(require_permissions("users:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(User)
    if not (user.role and user.role.name == "super_admin"):
        stmt = stmt.where(User.organization_id == user.organization_id)
    rows = (await db.execute(stmt.order_by(User.created_at.desc()))).scalars().all()
    return {
        "items": [
            {
                "id": u.id,
                "organization_id": u.organization_id,
                "email": u.email,
                "full_name": u.full_name,
                "role": u.role.name if u.role else "",
                "is_active": u.is_active,
                "mfa_enabled": u.mfa_enabled,
                "failed_login_attempts": u.failed_login_attempts,
                "locked": bool(u.locked_until and (u.locked_until.replace(tzinfo=utcnow().tzinfo) if u.locked_until.tzinfo is None else u.locked_until) > utcnow()),
                "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None,
            }
            for u in rows
        ]
    }


@router.post("/admin/users", status_code=status.HTTP_201_CREATED)
async def create_user(
    body: UserCreateRequest,
    request: Request,
    user: User = Depends(require_permissions("users:write")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    role = (await db.execute(select(Role).where(Role.name == body.role_name))).scalar_one_or_none()
    if not role:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid role name")
    if body.role_name == "super_admin" and (not user.role or user.role.name != "super_admin"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only Super Admin may create Super Admin accounts")

    existing = (await db.execute(select(User).where(User.organization_id == user.organization_id, User.email == body.email.lower().strip()))).scalar_one_or_none()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="User already exists in this organization")

    new_u = User(
        organization_id=user.organization_id,
        role_id=role.id,
        email=body.email.lower().strip(),
        full_name=body.full_name.strip(),
        password_hash=hash_password(body.password),
        is_active=True,
    )
    db.add(new_u)
    db.add(AuditLog(organization_id=user.organization_id, actor_user_id=user.id, actor_email=user.email, action="admin.user.created", resource_type="user", ip_address=request.client.host if request.client else None, details_json={"email": new_u.email, "role": role.name}))
    await db.commit()
    return {"id": new_u.id, "email": new_u.email, "full_name": new_u.full_name, "role": role.name}


@router.patch("/admin/users/{target_user_id}")
async def update_user(
    target_user_id: str,
    body: UserUpdateRequest,
    user: User = Depends(require_permissions("users:write")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    target = (await db.execute(select(User).where(User.id == target_user_id, User.organization_id == user.organization_id))).scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    if body.role_name is not None:
        role = (await db.execute(select(Role).where(Role.name == body.role_name))).scalar_one()
        target.role_id = role.id
    if body.is_active is not None:
        target.is_active = body.is_active
    if body.mfa_enabled is not None:
        target.mfa_enabled = body.mfa_enabled
    if body.unlock_account:
        target.failed_login_attempts = 0
        target.locked_until = None
    db.add(AuditLog(organization_id=user.organization_id, actor_user_id=user.id, actor_email=user.email, action="admin.user.updated", resource_type="user", resource_id=target.id))
    await db.commit()
    return {"id": target.id, "is_active": target.is_active, "mfa_enabled": target.mfa_enabled}


@router.get("/admin/audit-logs")
async def list_audit_logs(
    user: User = Depends(require_permissions("audit:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rows = (await db.execute(select(AuditLog).where(AuditLog.organization_id == user.organization_id).order_by(AuditLog.created_at.desc()).limit(250))).scalars().all()
    return {
        "items": [
            {
                "id": a.id,
                "actor_email": a.actor_email,
                "action": a.action,
                "resource_type": a.resource_type,
                "resource_id": a.resource_id,
                "outcome": a.outcome,
                "ip_address": a.ip_address,
                "details": a.details_json,
                "created_at": a.created_at.isoformat(),
            }
            for a in rows
        ]
    }


@router.get("/admin/roles")
async def list_roles(user: User = Depends(require_permissions("users:read")), db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    roles = (await db.execute(select(Role).order_by(Role.name.asc()))).scalars().all()
    return {"items": [{"id": r.id, "name": r.name, "description": r.description, "is_system": r.is_system} for r in roles]}


@router.get("/admin/organizations")
async def list_organizations(user: User = Depends(require_permissions("dashboard:read")), db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    stmt = select(Organization)
    if not (user.role and user.role.name == "super_admin"):
        stmt = stmt.where(Organization.id == user.organization_id)
    rows = (await db.execute(stmt)).scalars().all()
    return {"items": [{"id": o.id, "name": o.name, "slug": o.slug, "tier": o.tier, "retention_days": o.retention_days} for o in rows]}


@router.get("/settings")
async def get_org_settings(user: User = Depends(require_permissions("dashboard:read")), db: AsyncSession = Depends(get_db), settings: Settings = Depends(get_settings)) -> dict[str, Any]:
    org = (await db.execute(select(Organization).where(Organization.id == user.organization_id))).scalar_one()
    return {
        "organization_name": org.name,
        "retention_days": org.retention_days,
        "demo_mode": bool((org.settings_json or {}).get("demo_mode", settings.sentinelx_demo_mode)),
        "llm_provider": (org.settings_json or {}).get("llm_provider", settings.llm_provider),
        "risk_weights": (org.settings_json or {}).get("risk_weights", {}),
    }


@router.patch("/settings")
async def update_org_settings(
    body: SettingsUpdateRequest,
    user: User = Depends(require_permissions("settings:write")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    org = (await db.execute(select(Organization).where(Organization.id == user.organization_id))).scalar_one()
    cfg = dict(org.settings_json or {})
    if body.retention_days is not None:
        org.retention_days = body.retention_days
    if body.demo_mode is not None:
        cfg["demo_mode"] = body.demo_mode
    if body.llm_provider is not None:
        cfg["llm_provider"] = body.llm_provider
    org.settings_json = cfg
    db.add(AuditLog(organization_id=user.organization_id, actor_user_id=user.id, actor_email=user.email, action="settings.updated", resource_type="organization", resource_id=org.id))
    await db.commit()
    return {"status": "updated", "retention_days": org.retention_days, "settings": cfg}
