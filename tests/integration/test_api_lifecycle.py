from __future__ import annotations

import pytest


async def _login(client, email: str, password: str) -> dict[str, str]:
    r = await client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    data = r.json()
    return {"Authorization": f"Bearer {data['access_token']}", "X-CSRF-Token": data["csrf_token"]}


@pytest.mark.asyncio
async def test_auth_refresh_logout_and_dashboard_summary(test_app):
    client, _factory, _settings = test_app
    # Health & metrics endpoints
    assert (await client.get("/healthz")).status_code == 200
    assert "sentinelx_http_requests_total" in (await client.get("/metrics")).text

    r = await client.post("/api/v1/auth/login", json={"email": "analyst@sentinelx.local", "password": "SentinelX!Analyst2026"})
    assert r.status_code == 200
    tokens = r.json()
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}

    me = await client.get("/api/v1/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["role"] == "security_analyst"

    # Refresh token rotation
    ref = await client.post("/api/v1/auth/refresh", headers={"Authorization": f"Bearer {tokens['refresh_token']}"})
    assert ref.status_code == 200
    new_headers = {"Authorization": f"Bearer {ref.json()['access_token']}"}

    summary = await client.get("/api/v1/dashboard/summary?hours=168", headers=new_headers)
    assert summary.status_code == 200
    sjson = summary.json()
    assert sjson["demo_mode"] is True
    assert sjson["kpis"]["total_events"] >= 8
    assert len(sjson["recent_incidents"]) >= 3

    # Logout revokes active sessions
    assert (await client.post("/api/v1/auth/logout", headers=new_headers)).status_code == 200
    assert (await client.get("/api/v1/auth/me", headers=new_headers)).status_code == 401


@pytest.mark.asyncio
async def test_ingestion_deduplication_dlq_detections_incidents_graph_copilot_reports(test_app):
    client, _factory, _settings = test_app
    analyst_h = await _login(client, "analyst@sentinelx.local", "SentinelX!Analyst2026")
    mgr_h = await _login(client, "manager@sentinelx.local", "SentinelX!SocMgr2026")

    # 1. Single event ingest triggers rule + ML detections + correlated incident + attack graph
    payload = {
        "source": "firewall",
        "event_type": "unexpected_outbound_flow",
        "idempotency_key": "integ-uniq-001",
        "source_ip": "10.20.4.15",
        "destination_ip": "185.220.101.47",
        "destination_port": 4444,
        "protocol": "TCP",
        "asset_name": "db-prod-01",
        "username": "svc_backup",
        "severity": "critical",
        "bytes_out": 85000000,
        "payload": {"connection_count": 320},
    }
    ing1 = await client.post("/api/v1/events/ingest", headers=analyst_h, json=payload)
    assert ing1.status_code == 201, ing1.text
    d1 = ing1.json()
    assert d1["status"] == "ingested"
    assert len(d1["detections"]) >= 1
    assert d1["incident_id"] is not None

    # 2. Duplicate ingestion deduplicates cleanly
    ing_dup = await client.post("/api/v1/events/ingest", headers=analyst_h, json=payload)
    assert ing_dup.status_code == 201
    assert ing_dup.json()["status"] == "duplicate"

    # 3. Batch ingestion sends malformed records to DLQ instead of dropping silently
    batch = await client.post(
        "/api/v1/events/ingest/batch",
        headers=analyst_h,
        json={"format": "json", "raw_lines": ['{"event_type":"ssh_login","source":"syslog"}', "NOT_JSON_BROKEN_LINE"]},
    )
    assert batch.status_code == 201
    assert batch.json()["ingested"] == 1
    assert batch.json()["dlq_failed"] == 1
    dlq = await client.get("/api/v1/events/dlq", headers=analyst_h)
    assert len(dlq.json()["items"]) >= 1

    # 4. Invalid event payload fails Pydantic validation (422)
    bad = await client.post("/api/v1/events/ingest", headers=analyst_h, json={"event_type": "x", "destination_port": 99999})
    assert bad.status_code == 422

    # 5. Attack graph contains evidence-backed nodes & disclaimer
    inc_id = d1["incident_id"]
    graph = await client.get(f"/api/v1/attack-graph/incident/{inc_id}", headers=analyst_h)
    assert graph.status_code == 200
    assert len(graph.json()["nodes"]) >= 3
    assert "do not imply a confirmed attack chain" in graph.json()["disclaimer"]

    # 6. AI Copilot cites stored evidence + handles missing evidence case cleanly
    inv = await client.post("/api/v1/investigations", headers=analyst_h, json={"incident_id": inc_id})
    assert inv.status_code == 201
    inv_id = inv.json()["id"]
    assert len(inv.json()["evidence_references"]) >= 1
    ask = await client.post(f"/api/v1/investigations/{inv_id}/ask", headers=analyst_h, json={"question": "Which IPs were observed?"})
    assert ask.status_code == 200
    assert "EV-EVT-" in ask.json()["messages"][-1]["content"]

    # Incident with zero linked events clearly indicates insufficient evidence
    empty_inc = await client.post("/api/v1/incidents", headers=analyst_h, json={"title": "Empty Test Incident", "severity": "low"})
    empty_inv = await client.post("/api/v1/investigations", headers=analyst_h, json={"incident_id": empty_inc.json()["id"]})
    assert empty_inv.status_code == 201
    assert "INSUFFICIENT EVIDENCE" in empty_inv.json()["hypothesis_text"]

    # 7. Approval-gated playbook workflow + audit trail
    pbs = (await client.get("/api/v1/playbooks", headers=analyst_h)).json()["items"]
    destr_pb = next(p for p in pbs if p["is_destructive"])
    req_exec = await client.post(f"/api/v1/playbooks/{destr_pb['id']}/execute", headers=analyst_h, json={"incident_id": inc_id, "dry_run": True, "justification": "Containment check"})
    assert req_exec.status_code == 201
    assert req_exec.json()["status"] == "pending_approval"
    app_id = req_exec.json()["approval_id"]

    # SOC Manager approves execution
    dec = await client.post(f"/api/v1/approvals/{app_id}/decide", headers=mgr_h, json={"decision": "approved", "justification": "Verified critical DB exfil"})
    assert dec.status_code == 200
    assert dec.json()["execution_status"] == "executed"

    # 8. ML Prediction endpoint & validation check
    bad_ml = await client.post("/api/v1/ml/predict", headers=analyst_h, json={"algorithm": "xgboost", "features": {}})
    assert bad_ml.status_code == 422
    ok_ml = await client.post("/api/v1/ml/predict", headers=analyst_h, json={"algorithm": "xgboost", "features": {"bytes_out": 90000000, "failed_auth_count": 9}})
    assert ok_ml.status_code == 200
    assert ok_ml.json()["epistemic_level"] == "ml_prediction"

    # 9. PDF & CSV report generation + download
    rep = await client.post("/api/v1/reports/generate", headers=analyst_h, json={"report_type": "daily_soc", "export_format": "pdf", "days": 7})
    assert rep.status_code == 201
    dl = await client.get(f"/api/v1/reports/{rep.json()['id']}/download", headers=analyst_h)
    assert dl.status_code == 200
    assert dl.content.startswith(b"%PDF-")

    # 10. Audit log check
    audits = await client.get("/api/v1/admin/audit-logs", headers=mgr_h)
    assert audits.status_code == 200
    assert any(a["action"] == "playbook.approval.approved" for a in audits.json()["items"])
