from __future__ import annotations

import json
import logging

import pytest

from sentinelx_api.core.logging import JsonRedactingFormatter
from sentinelx_api.services.intel_service import validate_external_ti_url


async def _login(client, email: str, password: str) -> tuple[dict[str, str], dict]:
    r = await client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200
    d = r.json()
    return {"Authorization": f"Bearer {d['access_token']}"}, d


@pytest.mark.asyncio
async def test_rbac_enforcement_across_roles(test_app):
    client, _factory, _settings = test_app

    # Unauthenticated access rejected
    assert (await client.get("/api/v1/incidents")).status_code == 401

    auditor_h, _ = await _login(client, "auditor@sentinelx.local", "SentinelX!Auditor2026")
    analyst_h, _ = await _login(client, "analyst@sentinelx.local", "SentinelX!Analyst2026")

    # Read-only auditor can read incidents & audit logs, CANNOT ingest, write incidents, approve playbooks, or manage users
    assert (await client.get("/api/v1/incidents", headers=auditor_h)).status_code == 200
    assert (await client.get("/api/v1/admin/audit-logs", headers=auditor_h)).status_code == 200
    assert (await client.post("/api/v1/events/ingest", headers=auditor_h, json={"event_type": "test"})).status_code == 403
    assert (await client.post("/api/v1/incidents", headers=auditor_h, json={"title": "Blocked"})).status_code == 403
    assert (await client.get("/api/v1/admin/users", headers=auditor_h)).status_code == 403

    # Security analyst cannot approve playbooks, promote ML models, or execute destructive playbooks without approval
    pbs = (await client.get("/api/v1/playbooks", headers=analyst_h)).json()["items"]
    destr_pb = next(p for p in pbs if p["is_destructive"])
    assert (await client.post(f"/api/v1/playbooks/{destr_pb['id']}/execute", headers=analyst_h, json={"dry_run": False})).status_code == 403

    approvals = (await client.get("/api/v1/approvals", headers=analyst_h)).json()["items"]
    assert (await client.post(f"/api/v1/approvals/{approvals[0]['id']}/decide", headers=analyst_h, json={"decision": "approved"})).status_code == 403

    models = (await client.get("/api/v1/ml/models", headers=analyst_h)).json()["items"]
    assert (await client.post(f"/api/v1/ml/models/{models[0]['id']}/promote", headers=analyst_h)).status_code == 403


@pytest.mark.asyncio
async def test_cross_tenant_isolation_prevents_leakage(test_app):
    client, _factory, _settings = test_app
    primary_h, _ = await _login(client, "analyst@sentinelx.local", "SentinelX!Analyst2026")
    partner_h, _ = await _login(client, "analyst@partner.local", "Partner!Analyst2026")

    primary_incs = (await client.get("/api/v1/incidents", headers=primary_h)).json()["items"]
    assert len(primary_incs) >= 1
    target_inc_id = primary_incs[0]["id"]

    # Partner tenant sees zero primary tenant incidents and gets 404/403 on direct ID access
    assert (await client.get("/api/v1/incidents", headers=partner_h)).json()["items"] == []
    assert (await client.get(f"/api/v1/incidents/{target_inc_id}", headers=partner_h)).status_code == 404
    assert (await client.post("/api/v1/investigations", headers=partner_h, json={"incident_id": target_inc_id})).status_code == 404
    assert (await client.get(f"/api/v1/attack-graph/incident/{target_inc_id}", headers=partner_h)).status_code == 404
    assert (await client.get(f"/api/v1/dashboard/summary?org_id={primary_incs[0]['organization_id']}", headers=partner_h)).status_code == 403


@pytest.mark.asyncio
async def test_csrf_lockout_and_security_headers(test_app):
    client, _factory, _settings = test_app
    # Cookie-based auth without X-CSRF-Token on POST fails with 403
    login_r = await client.post("/api/v1/auth/login", json={"email": "analyst@sentinelx.local", "password": "SentinelX!Analyst2026"})
    assert login_r.status_code == 200
    assert login_r.headers["X-Content-Type-Options"] == "nosniff"
    assert login_r.headers["X-Frame-Options"] == "DENY"

    # Client holds HttpOnly cookies automatically; POST without Authorization or X-CSRF-Token must be blocked
    csrf_fail = await client.post("/api/v1/incidents", json={"title": "CSRF Attempt"})
    assert csrf_fail.status_code == 403

    # Account lockout triggers after configured failed attempts (5)
    for _ in range(5):
        await client.post("/api/v1/auth/login", json={"email": "auditor@sentinelx.local", "password": "WrongPassword123!"})
    locked = await client.post("/api/v1/auth/login", json={"email": "auditor@sentinelx.local", "password": "SentinelX!Auditor2026"})
    assert locked.status_code == 423


def test_ssrf_url_validation_and_secret_redaction_in_logs():
    assert validate_external_ti_url("https://api.abuseipdb.com/api/v2/check") is True
    assert validate_external_ti_url("http://api.abuseipdb.com/api/v2/check") is False
    assert validate_external_ti_url("https://127.0.0.1/admin") is False
    assert validate_external_ti_url("https://169.254.169.254/latest/meta-data/") is False
    assert validate_external_ti_url("https://10.20.4.15/internal") is False

    fmt = JsonRedactingFormatter()
    record = logging.LogRecord(
        name="sentinelx.test",
        level=logging.INFO,
        pathname="x.py",
        lineno=1,
        msg="Request with Bearer super_secret_jwt_12345",
        args=(),
        exc_info=None,
    )
    record.extra_fields = {"api_key": "vt-secret-999", "password": "Password123!", "host": "db-prod-01"}  # type: ignore[attr-defined]
    rendered = json.loads(fmt.format(record))
    assert "super_secret_jwt_12345" not in rendered["message"]
    assert rendered["fields"]["api_key"] == "[REDACTED]"
    assert rendered["fields"]["password"] == "[REDACTED]"
    assert rendered["fields"]["host"] == "db-prod-01"
