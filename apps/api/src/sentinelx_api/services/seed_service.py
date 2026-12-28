from __future__ import annotations

import hashlib
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ml.training.run_pipeline import run_all_trainings
from sentinelx_api.core.config import Settings
from sentinelx_api.core.security import hash_password, sync_roles_and_permissions
from sentinelx_api.db.base import utcnow
from sentinelx_api.db.models import (
    AIInvestigation,
    AIEvidenceReference,
    Approval,
    Asset,
    AuditLog,
    Detection,
    DetectionRule,
    Incident,
    IncidentComment,
    IncidentEvidence,
    IncidentEvent,
    Integration,
    MLModel,
    MLModelVersion,
    MLTrainingRun,
    Notification,
    Organization,
    Playbook,
    PlaybookExecution,
    SecurityEvent,
    ThreatIndicator,
    ThreatSource,
    User,
)
from sentinelx_api.services.graph_service import build_incident_attack_graph
from sentinelx_api.services.intel_service import provider_statuses
from services.detection.risk_engine import DEFAULT_WEIGHTS, compute_risk_score
from services.detection.rule_engine import DEFAULT_RULE_DEFINITIONS


async def ensure_seed_data(db: AsyncSession, settings: Settings) -> dict[str, Any]:
    """
    Populates roles, organizations, development demo accounts, configurable rules,
    ML model registry records, playbooks, integrations, and clearly labeled SYNTHETIC SOC telemetry.
    Safe and idempotent; intended for development/demo bootstrap.
    """
    roles = await sync_roles_and_permissions(db)

    primary_org = (await db.execute(select(Organization).where(Organization.slug == "sentinelx-primary"))).scalar_one_or_none()
    if primary_org:
        return {"status": "already_seeded", "organization_id": primary_org.id}

    primary_org = Organization(
        name="SentinelX Enterprise SOC (Demo)",
        slug="sentinelx-primary",
        tier="enterprise",
        retention_days=90,
        settings_json={"demo_mode": True, "risk_weights": DEFAULT_WEIGHTS},
    )
    partner_org = Organization(
        name="Northstar Financial SOC (Tenant B)",
        slug="partner-beta",
        tier="enterprise",
        retention_days=180,
        settings_json={"demo_mode": True, "risk_weights": DEFAULT_WEIGHTS},
    )
    db.add_all([primary_org, partner_org])
    await db.flush()

    # Development / demo users (never use in real production; change passwords via Administration)
    demo_users_spec = [
        (primary_org.id, "super_admin", "superadmin@sentinelx.local", "Apex Super Admin", "SentinelX!DevAdmin2026"),
        (primary_org.id, "org_admin", "admin@sentinelx.local", "Aria Vance (Org Admin)", "SentinelX!OrgAdmin2026"),
        (primary_org.id, "soc_manager", "manager@sentinelx.local", "Marcus Chen (SOC Manager)", "SentinelX!SocMgr2026"),
        (primary_org.id, "security_analyst", "analyst@sentinelx.local", "Elena Rostova (Lead Analyst)", "SentinelX!Analyst2026"),
        (primary_org.id, "readonly_auditor", "auditor@sentinelx.local", "David Kim (Compliance Auditor)", "SentinelX!Auditor2026"),
        (partner_org.id, "security_analyst", "analyst@partner.local", "Partner Tenant Analyst", "Partner!Analyst2026"),
    ]
    users_by_email: dict[str, User] = {}
    for org_id, rname, email, full_name, pwd in demo_users_spec:
        u = User(
            organization_id=org_id,
            role_id=roles[rname].id,
            email=email,
            full_name=full_name,
            password_hash=hash_password(pwd),
            is_active=True,
            mfa_enabled=(rname in {"super_admin", "org_admin"}),
        )
        db.add(u)
        users_by_email[email] = u
    await db.flush()

    # Detection rules
    rules_by_key: dict[str, DetectionRule] = {}
    for org_id in [primary_org.id, partner_org.id]:
        for rdef in DEFAULT_RULE_DEFINITIONS:
            r = DetectionRule(
                organization_id=org_id,
                rule_key=rdef["rule_key"],
                name=rdef["name"],
                description=rdef["description"],
                category=rdef["category"],
                severity=rdef["severity"],
                confidence=rdef["confidence"],
                version=1,
                enabled=True,
                condition_json=rdef["condition_json"],
                mitre_tactic=rdef["mitre_tactic"],
            )
            db.add(r)
            if org_id == primary_org.id:
                rules_by_key[rdef["rule_key"]] = r
    await db.flush()

    # Assets (clearly labeled is_synthetic=True)
    now = utcnow()
    asset_specs = [
        ("db-prod-01", "10.20.4.15", "Ubuntu 24.04 LTS", "database", "Core Data Platform", "production", "critical", 84.0),
        ("dc-auth-01", "10.10.1.10", "Windows Server 2022", "identity_controller", "IAM Engineering", "production", "critical", 71.0),
        ("app-api-02", "10.20.8.42", "Debian 12", "api_gateway", "Payments Engineering", "production", "high", 48.0),
        ("jump-host-01", "10.10.2.5", "Rocky Linux 9", "bastion", "Infrastructure Ops", "production", "high", 62.0),
        ("eng-laptop-19", "10.30.14.88", "macOS 15", "workstation", "Frontend Team", "corporate", "medium", 26.0),
    ]
    assets: dict[str, Asset] = {}
    for host, ip, os_name, atype, owner, env, crit, risk in asset_specs:
        a = Asset(
            organization_id=primary_org.id,
            hostname=host,
            ip_address=ip,
            operating_system=os_name,
            asset_type=atype,
            business_owner=owner,
            environment=env,
            criticality=crit,
            monitoring_status="active",
            risk_score=risk,
            last_seen_at=now - timedelta(minutes=3),
            tags_json={"demo_synthetic": True},
            is_synthetic=True,
        )
        db.add(a)
        assets[host] = a
    db.add(
        Asset(
            organization_id=partner_org.id,
            hostname="tenant-b-core-01",
            ip_address="10.88.0.12",
            operating_system="Ubuntu 24.04",
            asset_type="server",
            business_owner="Northstar Ops",
            environment="production",
            criticality="high",
            risk_score=22.0,
            is_synthetic=True,
        )
    )
    await db.flush()

    # Threat Sources & Indicators
    for pstat in provider_statuses(settings):
        db.add(
            ThreatSource(
                organization_id=primary_org.id,
                name=pstat["name"],
                provider_type=pstat["provider_type"],
                enabled=pstat["enabled"],
                configured=pstat["configured"],
                rate_limit_per_min=pstat["rate_limit_per_min"],
                config_json={"license_note": pstat["license_note"]},
            )
        )
    ioc1 = ThreatIndicator(
        organization_id=primary_org.id,
        indicator="185.220.101.47",
        ioc_type="ipv4",
        source_name="manual",
        reputation="malicious",
        confidence=0.92,
        analyst_notes="Synthetic demo IOC representing recurring brute-force & C2 relay IP.",
    )
    ioc2 = ThreatIndicator(
        organization_id=primary_org.id,
        indicator="exfil-cdn-update.invalid",
        ioc_type="domain",
        source_name="manual",
        reputation="suspicious",
        confidence=0.81,
        analyst_notes="Synthetic high-entropy domain used in DNS tunneling demo telemetry.",
    )
    db.add_all([ioc1, ioc2])
    await db.flush()

    # Synthetic Security Events
    ev_specs = [
        ("auth_failure", "syslog", "185.220.101.47", "10.10.1.10", 54120, 22, "TCP", "dc-auth-01", "svc_backup", "high", "DE", "Frankfurt", 2400, 1200, {"failed_count": 14, "process": "sshd"}, 45),
        ("auth_failure", "syslog", "185.220.101.47", "10.10.2.5", 54128, 22, "TCP", "jump-host-01", "svc_backup", "high", "DE", "Frankfurt", 1800, 900, {"failed_count": 9, "process": "sshd"}, 42),
        ("sudo_escalation", "endpoint_telemetry", "10.10.2.5", "10.20.4.15", 49102, 5432, "TCP", "db-prod-01", "svc_backup", "high", "US", "Ashburn", 4200, 8100, {"is_privileged": True, "process": "sudo"}, 35),
        ("unexpected_outbound_flow", "firewall", "10.20.4.15", "185.220.101.47", 51822, 4444, "TCP", "db-prod-01", "svc_backup", "critical", "DE", "Frankfurt", 120000, 74500000, {"connection_count": 310, "process": "curl"}, 28),
        ("dns_query", "zeek", "10.20.8.42", "8.8.8.8", 55321, 53, "UDP", "app-api-02", None, "high", "NL", "Amsterdam", 520, 1840, {"query": "a9f8d7c6e5b4123987654321fedcba01.exfil-cdn-update.invalid", "dns_entropy": 4.28}, 22),
        ("suricata_alert", "suricata", "198.51.100.77", "10.20.8.42", 44190, 443, "TCP", "app-api-02", None, "medium", "GB", "London", 14200, 3400, {"signature": "ET SCAN Web Scanner"}, 18),
        ("http_request", "json_log", "10.30.14.88", "10.20.8.42", 58201, 443, "TCP", "eng-laptop-19", "elena.rostova", "informational", "US", "New York", 1240, 8900, {"status_code": 200}, 12),
        ("dns_query", "dns", "10.30.14.88", "10.10.1.10", 60211, 53, "UDP", "eng-laptop-19", "elena.rostova", "low", "US", "New York", 120, 240, {"query": "internal-git.corp.local", "dns_entropy": 2.45}, 8),
    ]
    created_events: list[SecurityEvent] = []
    for i, (etype, src, sip, dip, sport, dport, proto, asset_key, usr, sev, cc, city, bin_b, bout_b, payload, mins_ago) in enumerate(ev_specs, start=1):
        a = assets.get(asset_key)
        ev = SecurityEvent(
            organization_id=primary_org.id,
            asset_id=a.id if a else None,
            idempotency_key=f"demo-seed-evt-{i:03d}",
            event_timestamp=now - timedelta(minutes=mins_ago),
            source=src,
            event_type=etype,
            source_ip=sip,
            destination_ip=dip,
            source_port=sport,
            destination_port=dport,
            protocol=proto,
            asset_name=asset_key,
            username=usr,
            severity=sev,
            detection_method="rule+ml_pipeline",
            confidence=0.91 if sev in {"critical", "high"} else 0.78,
            status="detected" if sev in {"critical", "high", "medium"} else "ingested",
            epistemic_level="observed_fact",
            geo_country=cc,
            geo_city=city,
            bytes_in=bin_b,
            bytes_out=bout_b,
            is_synthetic=True,
            normalized_payload=payload,
            raw_excerpt=f"[DEMO SYNTHETIC] {src} {etype} {sip}->{dip}:{dport} asset={asset_key}",
        )
        db.add(ev)
        created_events.append(ev)
    await db.flush()

    # Train real ML models cleanly (artifacts in ml/models, MLflow in ./mlruns)
    manifest = run_all_trainings(artifact_dir=settings.ml_models_dir, tracking_uri=settings.mlflow_tracking_uri)
    model_records: dict[str, tuple[MLModel, MLModelVersion]] = {}
    for key, name, algo, task, exp, status in [
        ("iso_forest_telemetry", "Telemetry Isolation Forest", "isolation_forest", "anomaly_detection", False, "production"),
        ("xgb_intrusion_clf", "XGBoost Threat Classifier", "xgboost", "classification", False, "production"),
        ("pytorch_seq_gru", "PyTorch Behavioral Sequence GRU [Experimental]", "pytorch_sequence", "sequence_experimental", True, "experimental"),
    ]:
        info = manifest[algo]
        m = MLModel(
            organization_id=primary_org.id,
            model_key=key,
            name=name,
            algorithm=algo,
            task_type=task,
            status=status,
            is_experimental=exp,
            feature_schema_json={"features": ["connection_frequency", "bytes_in", "bytes_out", "unique_dest_count", "protocol_tcp_ratio", "hour_of_day", "failed_auth_count", "dns_query_entropy", "asset_baseline_deviation"]},
        )
        db.add(m)
        await db.flush()
        mv = MLModelVersion(
            model_id=m.id,
            version=info["version"],
            mlflow_run_id=info.get("mlflow_run_id"),
            artifact_path=info["artifact_path"],
            stage="production" if not exp else "staging",
            approved_by_id=users_by_email["manager@sentinelx.local"].id if not exp else None,
            metrics_json=info["metrics"],
            drift_json=manifest["baseline_drift"],
        )
        db.add(mv)
        db.add(
            MLTrainingRun(
                organization_id=primary_org.id,
                model_id=m.id,
                triggered_by_id=users_by_email["admin@sentinelx.local"].id,
                dataset_name="synthetic_soc_telemetry_v1",
                dataset_rows=info["dataset_rows"],
                hyperparameters_json={"seed": 42},
                metrics_json=info["metrics"],
                status="completed",
                finished_at=now,
            )
        )
        model_records[algo] = (m, mv)
    await db.flush()

    # Detections + Incidents
    risk1 = compute_risk_score(
        event_severity="critical", ml_anomaly_score=0.91, rule_confidence=0.93,
        asset_criticality="critical", threat_intel_match=True, event_frequency=8, evidence_quality=0.94,
    )
    risk2 = compute_risk_score(
        event_severity="high", ml_anomaly_score=0.79, rule_confidence=0.82,
        asset_criticality="high", threat_intel_match=True, event_frequency=4, evidence_quality=0.88,
    )
    risk3 = compute_risk_score(
        event_severity="medium", ml_anomaly_score=0.58, rule_confidence=0.79,
        asset_criticality="high", threat_intel_match=False, event_frequency=2, evidence_quality=0.85,
    )

    det1 = Detection(
        organization_id=primary_org.id, event_id=created_events[3].id, rule_id=rules_by_key["rule_unexpected_outbound"].id,
        source_type="rule", epistemic_level="observed_fact", title="Database Outbound Transfer to Known Malicious IP (185.220.101.47)",
        severity="critical", confidence=risk1.confidence_score, risk_score=risk1.risk_score, risk_category=risk1.risk_category,
        explanation_json={"factors": risk1.contributing_factors, "explanation": risk1.explanation},
    )
    det2 = Detection(
        organization_id=primary_org.id, event_id=created_events[4].id, rule_id=rules_by_key["rule_suspicious_dns"].id,
        source_type="ml_anomaly", epistemic_level="ml_prediction", title="High-Entropy DNS Query to Suspicious Domain (app-api-02)",
        severity="high", confidence=risk2.confidence_score, risk_score=risk2.risk_score, risk_category=risk2.risk_category,
        explanation_json={"factors": risk2.contributing_factors, "explanation": risk2.explanation},
    )
    det3 = Detection(
        organization_id=primary_org.id, event_id=created_events[5].id, rule_id=rules_by_key["rule_unusual_port"].id,
        source_type="rule", epistemic_level="observed_fact", title="Suricata Web Scanner Probe against app-api-02",
        severity="medium", confidence=risk3.confidence_score, risk_score=risk3.risk_score, risk_category=risk3.risk_category,
        explanation_json={"factors": risk3.contributing_factors, "explanation": risk3.explanation},
    )
    db.add_all([det1, det2, det3])

    inc1 = Incident(
        organization_id=primary_org.id,
        title="Suspicious Auth Failures & Outbound Exfiltration Pattern on db-prod-01",
        description="Synthetic demo incident correlating SSH failures from 185.220.101.47, privilege escalation on jump-host-01, and 74.5 MB outbound flow from db-prod-01.",
        severity="critical",
        status="investigating",
        risk_score=risk1.risk_score,
        confidence=risk1.confidence_score,
        epistemic_level="ml_prediction",
        detection_source="rule+ml_correlation",
        assigned_to_id=users_by_email["analyst@sentinelx.local"].id,
        primary_asset_id=assets["db-prod-01"].id,
        investigation_notes="Initial triage shows svc_backup account involved across jump-host-01 and db-prod-01.",
        mttd_seconds=18,
        is_synthetic=True,
    )
    inc2 = Incident(
        organization_id=primary_org.id,
        title="Potential DNS Tunneling Anomaly from app-api-02",
        description="Synthetic demo incident flagging high-entropy DNS subdomain lookups to exfil-cdn-update.invalid.",
        severity="high",
        status="triaged",
        risk_score=risk2.risk_score,
        confidence=risk2.confidence_score,
        epistemic_level="ml_prediction",
        detection_source="ml_anomaly",
        assigned_to_id=users_by_email["manager@sentinelx.local"].id,
        primary_asset_id=assets["app-api-02"].id,
        mttd_seconds=24,
        is_synthetic=True,
    )
    inc3 = Incident(
        organization_id=primary_org.id,
        title="External Web Scanner Reconnaissance Resolved",
        description="Automated perimeter probe against HTTPS gateway; confirmed blocked by WAF.",
        severity="low",
        status="resolved",
        risk_score=28.0,
        confidence=0.86,
        epistemic_level="analyst_conclusion",
        detection_source="suricata",
        assigned_to_id=users_by_email["analyst@sentinelx.local"].id,
        primary_asset_id=assets["app-api-02"].id,
        analyst_conclusion="Verified benign automated vulnerability scan blocked at edge firewall.",
        resolution_summary="Blocked by edge policy; no internal follow-through observed.",
        mttd_seconds=15,
        mttr_seconds=420,
        resolved_at=now - timedelta(minutes=5),
        is_synthetic=True,
    )
    db.add_all([inc1, inc2, inc3])
    await db.flush()

    for ev in created_events[:4]:
        db.add(IncidentEvent(incident_id=inc1.id, event_id=ev.id))
        db.add(
            IncidentEvidence(
                organization_id=primary_org.id,
                incident_id=inc1.id,
                added_by_id=users_by_email["analyst@sentinelx.local"].id,
                title=f"Observed {ev.event_type} ({ev.source})",
                evidence_type="security_event",
                reference_uri=f"event://{ev.id}",
                sha256=hashlib.sha256(ev.raw_excerpt.encode("utf-8")).hexdigest(),
                epistemic_level="observed_fact",
                metadata_json={"source_ip": ev.source_ip, "destination_ip": ev.destination_ip},
            )
        )
    db.add(IncidentEvent(incident_id=inc2.id, event_id=created_events[4].id))
    db.add(IncidentEvent(incident_id=inc3.id, event_id=created_events[5].id))
    db.add(
        IncidentComment(
            organization_id=primary_org.id,
            incident_id=inc1.id,
            author_id=users_by_email["analyst@sentinelx.local"].id,
            body="Confirmed svc_backup account was not scheduled for off-hours maintenance on db-prod-01. Pending endpoint process capture.",
            epistemic_level="analyst_conclusion",
        )
    )
    await db.flush()

    await build_incident_attack_graph(db, primary_org.id, inc1.id)
    await build_incident_attack_graph(db, primary_org.id, inc2.id)

    # Grounded AI Investigation draft
    ai_inv = AIInvestigation(
        organization_id=primary_org.id,
        incident_id=inc1.id,
        created_by_id=users_by_email["analyst@sentinelx.local"].id,
        provider="deterministic",
        model_name="sentinelx-rag-rules-v1",
        prompt_version="inv-prompt-v1.0",
        epistemic_level="ai_hypothesis",
        summary_text="[OBSERVED FACTS] 4 linked events from 185.220.101.47 across dc-auth-01, jump-host-01, and db-prod-01.",
        hypothesis_text="[AI HYPOTHESIS — UNVERIFIED] Activity pattern resembles credential reuse followed by anomalous outbound transfer; requires endpoint memory/process validation.",
        missing_evidence_json={"items": ["Full netflow capture for 185.220.101.47:4444", "Analyst final determination"]},
        checklist_json={"items": ["Verify svc_backup SSH keys", "Confirm 185.220.101.47 block status with NetOps", "Collect endpoint process tree on db-prod-01"]},
        recommended_actions_json={"items": ["Run 'Collect host evidence' in dry-run", "Request human approval before recommending isolation of db-prod-01"]},
        messages_json={"items": []},
        metadata_json={"fallback_active": True, "evidence_count": 4},
    )
    db.add(ai_inv)
    await db.flush()
    db.add(
        AIEvidenceReference(
            investigation_id=ai_inv.id,
            evidence_code="EV-EVT-001",
            source_table="security_events",
            source_id=created_events[3].id,
            excerpt=created_events[3].raw_excerpt,
            epistemic_level="observed_fact",
        )
    )

    # Playbooks + pending Approval
    pb_specs = [
        ("pb_investigate_auth", "Investigate repeated login failures", "Queries recent auth failures and account lockouts across identity controllers.", False, False, "Read-only diagnostic; no rollback required."),
        ("pb_enrich_ip", "Enrich suspicious IP", "Checks internal IOC store and configured read-only threat feeds.", False, False, "No system state modified."),
        ("pb_collect_evidence", "Collect host evidence", "Queues read-only forensic artifact snapshot on authorized endpoint telemetry.", True, False, "Delete temporary bundle if unneeded."),
        ("pb_create_task", "Create analyst task", "Creates triage assignment task for incident owner.", False, False, "Close task in ticket queue."),
        ("pb_notify_owner", "Notify incident owner", "Sends alert summary to configured SOC manager / incident channel.", False, False, "Send cancellation update notice."),
        ("pb_recommend_isolation", "Recommend endpoint isolation", "DESTRUCTIVE RECOMMENDATION: prepares network quarantine proposal; never executes without human approval.", True, True, "Restore endpoint network policy via NAC release."),
        ("pb_recommend_disable_acct", "Recommend account disablement", "DESTRUCTIVE RECOMMENDATION: proposes IAM account suspension; requires explicit SOC Manager/Admin approval.", True, True, "Re-enable IAM account via Directory Services."),
    ]
    pbs: dict[str, Playbook] = {}
    for key, name, desc, req_app, destr, rollback in pb_specs:
        pb = Playbook(
            organization_id=primary_org.id,
            playbook_key=key,
            name=name,
            description=desc,
            requires_approval=req_app,
            is_destructive=destr,
            dry_run_default=True,
            enabled=True,
            steps_json={"steps": ["Validate target asset/account scope", "Verify dry-run impact preview", "Await authorized analyst/manager approval" if req_app else "Execute safe read-only step"]},
            rollback_instructions=rollback,
        )
        db.add(pb)
        pbs[key] = pb
    await db.flush()

    pb_exec = PlaybookExecution(
        organization_id=primary_org.id,
        playbook_id=pbs["pb_recommend_isolation"].id,
        incident_id=inc1.id,
        requested_by_id=users_by_email["analyst@sentinelx.local"].id,
        dry_run=True,
        status="pending_approval",
        result_json={"dry_run_preview": "Would propose isolating db-prod-01 (10.20.4.15) after human approval."},
    )
    db.add(pb_exec)
    await db.flush()
    db.add(
        Approval(
            organization_id=primary_org.id,
            execution_id=pb_exec.id,
            requested_by_id=users_by_email["analyst@sentinelx.local"].id,
            decision="pending",
            justification="Awaiting SOC Manager approval due to critical database tier.",
        )
    )

    # Integrations (never expose credentials; disabled until configured)
    for ikey, iname, cat, configured in [
        ("syslog_udp", "Syslog / CEF Collector", "siem", False),
        ("kafka_stream", "Kafka / Redpanda Stream", "siem", settings.kafka_enabled),
        ("minio_s3", "MinIO / S3 Evidence Vault", "storage", settings.s3_enabled),
        ("abuseipdb", "AbuseIPDB Enrichment", "threat_intel", bool(settings.abuseipdb_api_key)),
        ("virustotal", "VirusTotal v3", "threat_intel", bool(settings.virustotal_api_key)),
        ("slack_webhook", "SOC Incident Notifications Webhook", "messaging", False),
    ]:
        db.add(
            Integration(
                organization_id=primary_org.id,
                integration_key=ikey,
                name=iname,
                category=cat,
                status="configured" if configured else "unconfigured",
                enabled=configured,
                config_json={"requires_credentials": not configured},
            )
        )

    db.add(
        Notification(
            organization_id=primary_org.id,
            severity="critical",
            title="Critical Demo Incident Requires Review",
            message="db-prod-01 triggered unexpected outbound + repeated auth rules (DEMO DATA).",
            link_path=f"/incidents?id={inc1.id}",
        )
    )
    db.add(
        AuditLog(
            organization_id=primary_org.id,
            actor_user_id=users_by_email["superadmin@sentinelx.local"].id,
            actor_email="superadmin@sentinelx.local",
            action="system.bootstrap.seed",
            resource_type="organization",
            resource_id=primary_org.id,
            outcome="success",
            details_json={"demo_mode": True, "tables_populated": True},
        )
    )
    await db.commit()
    return {"status": "seeded", "organization_id": primary_org.id}
