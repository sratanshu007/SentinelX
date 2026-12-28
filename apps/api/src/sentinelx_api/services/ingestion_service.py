from __future__ import annotations

import hashlib
import time
from datetime import timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ml.features.extractor import extract_features_from_event
from ml.training.isolation_forest_trainer import predict_isolation_forest
from ml.training.xgboost_trainer import predict_xgboost
from sentinelx_api.core.config import Settings
from sentinelx_api.core.logging import get_logger
from sentinelx_api.core.metrics import DETECTIONS_TRIGGERED, INGESTED_EVENTS, ML_INFERENCE_LATENCY
from sentinelx_api.db.base import utcnow
from sentinelx_api.db.models import (
    Asset,
    AuditLog,
    DeadLetterEvent,
    Detection,
    DetectionRule,
    Incident,
    IncidentEvidence,
    IncidentEvent,
    MLModel,
    MLModelVersion,
    MLPrediction,
    Notification,
    Organization,
    SecurityEvent,
    ThreatIndicator,
)
from sentinelx_api.schemas.common import EventIngestRequest
from sentinelx_api.services.graph_service import build_incident_attack_graph
from sentinelx_api.services.websocket_manager import ws_manager
from services.detection.risk_engine import compute_risk_score
from services.detection.rule_engine import evaluate_rules
from services.ingestion.kafka_bridge import KafkaBridge
from services.ingestion.normalizer import normalize_event, parse_raw_line

log = get_logger("sentinelx.ingestion")

SEVERITY_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _max_sev(a: str, b: str) -> str:
    return a if SEVERITY_RANK.get(a, 0) >= SEVERITY_RANK.get(b, 0) else b


async def ingest_single_event(
    db: AsyncSession,
    org_id: str,
    req: EventIngestRequest,
    settings: Settings,
    actor_email: str = "ingestion-pipeline",
) -> dict[str, Any]:
    norm = normalize_event(org_id, req)

    # Idempotency check
    existing = (
        await db.execute(
            select(SecurityEvent).where(
                SecurityEvent.organization_id == org_id,
                SecurityEvent.idempotency_key == norm["idempotency_key"],
            )
        )
    ).scalar_one_or_none()
    if existing:
        INGESTED_EVENTS.labels(source=existing.source, severity=existing.severity, outcome="deduplicated").inc()
        return {"status": "duplicate", "event_id": existing.id, "detections": [], "incident_id": None}

    # Asset enrichment
    asset: Asset | None = None
    if norm["asset_name"]:
        asset = (
            await db.execute(select(Asset).where(Asset.organization_id == org_id, Asset.hostname == norm["asset_name"]))
        ).scalar_one_or_none()
    if not asset and norm["source_ip"]:
        asset = (
            await db.execute(select(Asset).where(Asset.organization_id == org_id, Asset.ip_address == norm["source_ip"]))
        ).scalar_one_or_none()

    event = SecurityEvent(
        organization_id=org_id,
        asset_id=asset.id if asset else None,
        status="ingested",
        epistemic_level="observed_fact",
        **norm,
    )
    db.add(event)
    await db.flush()

    if asset:
        asset.last_seen_at = event.event_timestamp

    # IOC enrichment strictly inside same org
    ioc_candidates = [v for v in [event.source_ip, event.destination_ip, (event.normalized_payload or {}).get("domain"), (event.normalized_payload or {}).get("hash")] if v]
    ioc_matches: list[ThreatIndicator] = []
    if ioc_candidates:
        ioc_matches = list(
            (
                await db.execute(
                    select(ThreatIndicator).where(
                        ThreatIndicator.organization_id == org_id,
                        ThreatIndicator.indicator.in_([str(x) for x in ioc_candidates]),
                    )
                )
            )
            .scalars()
            .all()
        )
    matched_indicator_strs = [i.indicator for i in ioc_matches]

    # Recent auth failure count + event frequency
    since = utcnow() - timedelta(minutes=30)
    recent_freq = int(
        (
            await db.execute(
                select(func.count(SecurityEvent.id)).where(
                    SecurityEvent.organization_id == org_id,
                    SecurityEvent.source_ip == event.source_ip,
                    SecurityEvent.event_timestamp >= since,
                )
            )
        ).scalar_one()
        or 1
    )
    recent_auth = 0
    if event.event_type in {"auth_failure", "ssh_failed_login", "iam_login_failed"}:
        recent_auth = int(
            (
                await db.execute(
                    select(func.count(SecurityEvent.id)).where(
                        SecurityEvent.organization_id == org_id,
                        SecurityEvent.event_type == event.event_type,
                        SecurityEvent.source_ip == event.source_ip,
                        SecurityEvent.event_timestamp >= since,
                    )
                )
            ).scalar_one()
            or 1
        )

    # Rule engine
    rules = list(
        (
            await db.execute(
                select(DetectionRule).where(DetectionRule.organization_id == org_id, DetectionRule.enabled.is_(True))
            )
        )
        .scalars()
        .all()
    )
    rule_matches = evaluate_rules(event, rules, recent_auth_failures=recent_auth, ioc_matches=matched_indicator_strs)

    # Configurable org risk weights
    org = (await db.execute(select(Organization).where(Organization.id == org_id))).scalar_one_or_none()
    org_weights = (org.settings_json or {}).get("risk_weights") if org else None

    # ML Feature Extraction & Inference (Isolation Forest + XGBoost)
    feats = extract_features_from_event(
        bytes_in=event.bytes_in,
        bytes_out=event.bytes_out,
        protocol=event.protocol,
        hour_of_day=event.event_timestamp.hour,
        normalized_payload=event.normalized_payload,
        recent_event_count=recent_freq,
        asset_risk_baseline=asset.risk_score if asset else 15.0,
    )

    t0 = time.perf_counter()
    iso_pred = predict_isolation_forest(feats, f"{settings.ml_models_dir}/isolation_forest_v1.joblib")
    iso_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    ML_INFERENCE_LATENCY.labels(algorithm="isolation_forest").observe(iso_ms / 1000.0)

    t1 = time.perf_counter()
    xgb_pred = predict_xgboost(feats, f"{settings.ml_models_dir}/xgboost_classifier_v1.joblib")
    xgb_ms = round((time.perf_counter() - t1) * 1000.0, 2)
    ML_INFERENCE_LATENCY.labels(algorithm="xgboost").observe(xgb_ms / 1000.0)

    # Link to active MLModelVersion rows if present
    ml_ver_rows = (
        await db.execute(
            select(MLModelVersion, MLModel)
            .join(MLModel, MLModel.id == MLModelVersion.model_id)
            .where(MLModel.organization_id == org_id)
        )
    ).all()
    ver_by_algo = {m.algorithm: v.id for v, m in ml_ver_rows}

    for algo, pred, lat in [("isolation_forest", iso_pred, iso_ms), ("xgboost", xgb_pred, xgb_ms)]:
        db.add(
            MLPrediction(
                organization_id=org_id,
                event_id=event.id,
                model_version_id=ver_by_algo.get(algo),
                prediction_label=pred["prediction_label"],
                anomaly_score=pred["anomaly_score"],
                risk_score=pred["normalized_risk_score"],
                confidence=pred["confidence"],
                latency_ms=lat,
                epistemic_level="ml_prediction",
                explanation_json={"feature_contributions": pred["feature_contributions"], "note": pred["explanation"]},
            )
        )

    top_ml_score = max(iso_pred["anomaly_score"], xgb_pred["anomaly_score"])
    asset_crit = asset.criticality if asset else "medium"
    ev_quality = 0.9 if (event.source_ip and event.raw_excerpt) else 0.65

    created_detections: list[Detection] = []
    highest_risk = 0.0
    highest_sev = event.severity

    for rm in rule_matches:
        risk = compute_risk_score(
            event_severity=rm.severity,
            ml_anomaly_score=top_ml_score,
            rule_confidence=rm.confidence,
            asset_criticality=asset_crit,
            threat_intel_match=bool(ioc_matches),
            event_frequency=recent_freq,
            evidence_quality=ev_quality,
            weights=org_weights,
        )
        det = Detection(
            organization_id=org_id,
            event_id=event.id,
            rule_id=rm.rule.id,
            source_type="rule",
            epistemic_level="observed_fact" if matched_indicator_strs else "ml_prediction",
            title=rm.title,
            severity=rm.severity,
            confidence=risk.confidence_score,
            risk_score=risk.risk_score,
            risk_category=risk.risk_category,
            scoring_version=risk.scoring_version,
            explanation_json={
                "matched_reason": rm.matched_reason,
                "evidence_fields": rm.evidence_fields,
                "factors": risk.contributing_factors,
                "explanation": risk.explanation,
            },
        )
        db.add(det)
        created_detections.append(det)
        highest_risk = max(highest_risk, risk.risk_score)
        highest_sev = _max_sev(highest_sev, rm.severity)
        DETECTIONS_TRIGGERED.labels(source_type="rule", severity=rm.severity).inc()

    # Record ML-based anomaly detection when ML flags high anomaly even without static rule hit
    if iso_pred["anomaly_score"] >= 0.68 or xgb_pred["anomaly_score"] >= 0.72:
        ml_sev = "high" if max(iso_pred["anomaly_score"], xgb_pred["anomaly_score"]) >= 0.85 else "medium"
        risk = compute_risk_score(
            event_severity=ml_sev,
            ml_anomaly_score=top_ml_score,
            rule_confidence=xgb_pred["confidence"],
            asset_criticality=asset_crit,
            threat_intel_match=bool(ioc_matches),
            event_frequency=recent_freq,
            evidence_quality=ev_quality,
            weights=org_weights,
        )
        det = Detection(
            organization_id=org_id,
            event_id=event.id,
            rule_id=None,
            source_type="ml_anomaly",
            epistemic_level="ml_prediction",
            title=f"ML Behavioral Anomaly on {event.asset_name or event.source_ip or event.event_type}",
            severity=ml_sev,
            confidence=risk.confidence_score,
            risk_score=risk.risk_score,
            risk_category=risk.risk_category,
            scoring_version=risk.scoring_version,
            explanation_json={
                "isolation_forest": iso_pred,
                "xgboost": xgb_pred,
                "factors": risk.contributing_factors,
                "explanation": risk.explanation,
                "note": "ML anomaly prediction — requires analyst validation; do not treat as confirmed attack.",
            },
        )
        db.add(det)
        created_detections.append(det)
        highest_risk = max(highest_risk, risk.risk_score)
        highest_sev = _max_sev(highest_sev, ml_sev)
        DETECTIONS_TRIGGERED.labels(source_type="ml_anomaly", severity=ml_sev).inc()

    if asset and highest_risk > asset.risk_score:
        asset.risk_score = round(min(100.0, highest_risk), 2)

    await db.flush()

    # Correlate into Security Incident if risk >= 58 or critical/high detection
    incident_id: str | None = None
    if created_detections and (highest_risk >= 58.0 or highest_sev in {"high", "critical"}):
        event.status = "detected"
        # Group into open incident matching source_ip or asset within last 4h if available
        recent_inc = (
            await db.execute(
                select(Incident)
                .where(
                    Incident.organization_id == org_id,
                    Incident.status.in_(["new", "triaged", "investigating"]),
                    Incident.primary_asset_id == asset.id if asset else Incident.title.contains(event.source_ip or event.event_type),
                )
                .order_by(Incident.created_at.desc())
            )
        ).scalars().first()

        if recent_inc:
            recent_inc.risk_score = max(recent_inc.risk_score, highest_risk)
            recent_inc.severity = _max_sev(recent_inc.severity, highest_sev)
            incident_obj = recent_inc
        else:
            incident_obj = Incident(
                organization_id=org_id,
                title=created_detections[0].title,
                description=f"Automated correlation of {len(created_detections)} detection(s) from {event.source} ({event.event_type}).",
                severity=highest_sev,
                status="new",
                risk_score=highest_risk,
                confidence=created_detections[0].confidence,
                epistemic_level="ml_prediction",
                detection_source=created_detections[0].source_type,
                primary_asset_id=asset.id if asset else None,
                mttd_seconds=12,
                is_synthetic=event.is_synthetic,
            )
            db.add(incident_obj)
            await db.flush()
            db.add(
                Notification(
                    organization_id=org_id,
                    severity=incident_obj.severity,
                    title=f"New {incident_obj.severity.upper()} Incident",
                    message=incident_obj.title,
                    link_path=f"/incidents?id={incident_obj.id}",
                )
            )
        incident_id = incident_obj.id

        # Link event & evidence cleanly
        existing_link = (
            await db.execute(
                select(IncidentEvent).where(IncidentEvent.incident_id == incident_obj.id, IncidentEvent.event_id == event.id)
            )
        ).scalar_one_or_none()
        if not existing_link:
            db.add(IncidentEvent(incident_id=incident_obj.id, event_id=event.id))
            db.add(
                IncidentEvidence(
                    organization_id=org_id,
                    incident_id=incident_obj.id,
                    title=f"Event Telemetry: {event.event_type}",
                    evidence_type="security_event",
                    reference_uri=f"event://{event.id}",
                    sha256=hashlib.sha256(event.raw_excerpt.encode("utf-8")).hexdigest(),
                    epistemic_level="observed_fact",
                    metadata_json={"source": event.source, "source_ip": event.source_ip, "destination_ip": event.destination_ip},
                )
            )
        await db.flush()
        await build_incident_attack_graph(db, org_id, incident_obj.id)

    await db.commit()

    # Optional Kafka publish + WebSocket live dashboard broadcast
    kafka = KafkaBridge(settings)
    await kafka.publish(settings.kafka_events_topic, event.id, {"event_id": event.id, "org_id": org_id, "severity": event.severity})
    await ws_manager.broadcast_org(
        org_id,
        {
            "type": "security_event",
            "event": {
                "id": event.id,
                "event_timestamp": event.event_timestamp.isoformat(),
                "source": event.source,
                "event_type": event.event_type,
                "source_ip": event.source_ip,
                "destination_ip": event.destination_ip,
                "source_port": event.source_port,
                "destination_port": event.destination_port,
                "protocol": event.protocol,
                "asset_name": event.asset_name,
                "username": event.username,
                "severity": event.severity,
                "detection_method": event.detection_method,
                "confidence": event.confidence,
                "status": event.status,
                "is_synthetic": event.is_synthetic,
            },
            "detections_count": len(created_detections),
            "incident_id": incident_id,
        },
    )
    INGESTED_EVENTS.labels(source=event.source, severity=event.severity, outcome="ingested").inc()
    return {
        "status": "ingested",
        "event_id": event.id,
        "detections": [{"id": d.id, "title": d.title, "risk_score": d.risk_score, "severity": d.severity} for d in created_detections],
        "incident_id": incident_id,
    }


async def ingest_raw_batch(
    db: AsyncSession,
    org_id: str,
    fmt: str,
    raw_lines: list[str],
    settings: Settings,
    actor_email: str = "batch-ingestion",
) -> dict[str, Any]:
    ingested = 0
    duplicates = 0
    failed_dlq = 0
    results: list[dict[str, Any]] = []

    for line in raw_lines:
        try:
            req = parse_raw_line(line, fmt)
            res = await ingest_single_event(db, org_id, req, settings, actor_email=actor_email)
            if res["status"] == "duplicate":
                duplicates += 1
            else:
                ingested += 1
            results.append(res)
        except Exception as exc:
            failed_dlq += 1
            dlq = DeadLetterEvent(
                organization_id=org_id,
                source=fmt,
                error_reason=str(exc)[:480],
                raw_payload=line[:4000],
                status="failed",
            )
            db.add(dlq)
            db.add(
                AuditLog(
                    organization_id=org_id,
                    actor_email=actor_email,
                    action="event.ingestion.dlq",
                    resource_type="dead_letter_event",
                    resource_id=dlq.id,
                    outcome="failed",
                    details_json={"error": str(exc)[:200], "source": fmt},
                )
            )
            await db.commit()
            INGESTED_EVENTS.labels(source=fmt, severity="informational", outcome="dlq").inc()

    return {"ingested": ingested, "duplicates": duplicates, "dlq_failed": failed_dlq, "results": results}
