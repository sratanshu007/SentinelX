from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

from ml.datasets.synthetic import FEATURE_COLUMNS, adapt_research_dataset, generate_synthetic_telemetry
from ml.evaluation.drift import evaluate_data_drift
from ml.features.extractor import extract_features_from_event, shannon_entropy
from ml.training.isolation_forest_trainer import predict_isolation_forest, train_isolation_forest
from ml.training.sequence_trainer import predict_sequence, train_sequence_model
from ml.training.xgboost_trainer import predict_xgboost, train_xgboost_classifier
from sentinelx_api.db.models import DetectionRule, SecurityEvent
from services.detection.risk_engine import compute_risk_score
from services.detection.rule_engine import evaluate_rules


def test_detection_rules_evaluate_multiple_rule_families():
    ev = SecurityEvent(
        organization_id="org-1",
        idempotency_key="k1",
        event_timestamp=datetime(2026, 12, 28, 2, 15, tzinfo=timezone.utc),
        source="firewall",
        event_type="auth_failure",
        source_ip="185.220.101.47",
        destination_ip="203.0.113.5",
        destination_port=4444,
        protocol="TCP",
        asset_name="db-core-01",
        username="svc_admin",
        severity="high",
        bytes_out=75_000_000,
        normalized_payload={"failed_count": 7, "query": "a9f8d7c6e5b4123987654321fedcba01abcdef.evil.invalid", "dns_entropy": 4.2, "is_privileged": True},
    )
    rules = [
        DetectionRule(organization_id="org-1", rule_key="rule_auth_brute_force", name="Brute Force", category="cred", severity="high", confidence=0.88, enabled=True, condition_json={"event_types": ["auth_failure"], "min_failed_count": 5}),
        DetectionRule(organization_id="org-1", rule_key="rule_unusual_volume", name="Volume Spike", category="exfil", severity="high", confidence=0.84, enabled=True, condition_json={"min_bytes_out": 50_000_000}),
        DetectionRule(organization_id="org-1", rule_key="rule_unexpected_outbound", name="Restricted Outbound", category="exfil", severity="critical", confidence=0.86, enabled=True, condition_json={"restricted_asset_prefixes": ["db-"]}),
        DetectionRule(organization_id="org-1", rule_key="rule_unusual_port", name="Suspicious Port", category="lat", severity="medium", confidence=0.79, enabled=True, condition_json={"suspicious_ports": [4444]}),
        DetectionRule(organization_id="org-1", rule_key="rule_known_ioc_match", name="IOC Match", category="ti", severity="critical", confidence=0.93, enabled=True, condition_json={"match_ioc": True}),
    ]
    matches = evaluate_rules(ev, rules, recent_auth_failures=7, ioc_matches=["185.220.101.47"])
    assert len(matches) == 5
    assert any(m.rule.rule_key == "rule_unexpected_outbound" for m in matches)


def test_risk_scoring_keeps_confidence_separate_from_severity_and_explains_factors():
    high_risk_low_conf = compute_risk_score(
        event_severity="critical",
        ml_anomaly_score=0.2,
        rule_confidence=0.2,
        asset_criticality="critical",
        threat_intel_match=False,
        event_frequency=2,
        evidence_quality=0.2,
    )
    assert high_risk_low_conf.confidence_level == "low"
    assert high_risk_low_conf.risk_score > 0
    assert len(high_risk_low_conf.contributing_factors) == 7
    assert "Primary drivers" in high_risk_low_conf.explanation


def test_ml_models_train_evaluate_heldout_and_compute_shap_and_drift(tmp_path: Path):
    batch = generate_synthetic_telemetry(n_samples=300, seed=7)
    assert batch.is_synthetic is True
    assert bool(batch.dataframe["is_synthetic"].all())

    iso = train_isolation_forest(artifact_dir=tmp_path, n_samples=400)
    assert "roc_auc" in iso["metrics"]
    assert "NOT confirmed attacks" in iso["metrics"]["note"]

    xgb = train_xgboost_classifier(artifact_dir=tmp_path, n_samples=400)
    for mkey in ["precision", "recall", "f1_score", "roc_auc", "pr_auc", "calibration_ece", "confusion_matrix"]:
        assert mkey in xgb["metrics"]
    assert xgb["metrics"]["data_leakage_checked"] is True
    assert xgb["metrics"]["roc_auc"] > 0.7

    feats = extract_features_from_event(bytes_in=500, bytes_out=80_000_000, protocol="TCP", hour_of_day=2, normalized_payload={"failed_count": 10, "dns_entropy": 4.2})
    iso_pred = predict_isolation_forest(feats, tmp_path / "isolation_forest_v1.joblib")
    xgb_pred = predict_xgboost(feats, tmp_path / "xgboost_classifier_v1.joblib")
    assert iso_pred["epistemic_level"] == "ml_prediction"
    assert len(xgb_pred["feature_contributions"]) == 4
    assert "shap_value" in xgb_pred["feature_contributions"][0]

    seq = train_sequence_model(artifact_dir=tmp_path, n_sequences=120, epochs=4)
    assert seq["is_experimental"] is True
    seq_pred = predict_sequence([feats, feats], tmp_path / "pytorch_sequence_exp_v1.pt")
    assert seq_pred["experimental"] is True

    ref = np.asarray(xgb["reference_features"], dtype=float)
    drift = evaluate_data_drift(ref, ref + 25.0)
    assert drift["overall_status"] == "drift_detected"
    assert len(drift["drifted_features"]) >= 1

    # Research dataset adapter & Shannon entropy check
    raw_df = pd.DataFrame({"Total Fwd Packets": [12, 40], "sbytes": [100, 9000], "dbytes": [200, 40000], "Label": ["BENIGN", "DDoS"]})
    adapted = adapt_research_dataset("CIC-IDS2017", raw_df)
    assert adapted["rows"] == 2
    assert list(adapted["frame"][FEATURE_COLUMNS].columns) == FEATURE_COLUMNS
    assert shannon_entropy("aaaa") == 0.0 and shannon_entropy("a9f8d7c6e5b4") > 2.5
