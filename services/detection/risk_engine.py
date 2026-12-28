from __future__ import annotations

from dataclasses import dataclass
from typing import Any

SEVERITY_SCORES = {
    "critical": 1.0,
    "high": 0.8,
    "medium": 0.55,
    "low": 0.3,
    "informational": 0.1,
}

CRITICALITY_SCORES = {
    "critical": 1.0,
    "high": 0.78,
    "medium": 0.5,
    "low": 0.25,
}

DEFAULT_WEIGHTS: dict[str, float] = {
    "event_severity": 0.22,
    "ml_anomaly_score": 0.20,
    "rule_confidence": 0.18,
    "asset_criticality": 0.16,
    "threat_intel_match": 0.14,
    "event_frequency": 0.05,
    "evidence_quality": 0.05,
}


@dataclass
class RiskAssessment:
    risk_score: float
    risk_category: str
    confidence_level: str
    confidence_score: float
    scoring_version: str
    contributing_factors: list[dict[str, Any]]
    explanation: str


def compute_risk_score(
    *,
    event_severity: str,
    ml_anomaly_score: float,
    rule_confidence: float,
    asset_criticality: str,
    threat_intel_match: bool,
    event_frequency: int,
    evidence_quality: float,
    weights: dict[str, float] | None = None,
    scoring_version: str = "risk-v1.0",
) -> RiskAssessment:
    """
    Explainable multi-factor risk scorer.
    Explicitly keeps Confidence separate from Severity and final Risk Score (0-100).
    """
    w = dict(DEFAULT_WEIGHTS)
    if weights:
        w.update(weights)
    total_w = sum(w.values()) or 1.0

    sev_norm = SEVERITY_SCORES.get(event_severity.lower(), 0.2)
    ml_norm = max(0.0, min(1.0, float(ml_anomaly_score)))
    rule_norm = max(0.0, min(1.0, float(rule_confidence)))
    asset_norm = CRITICALITY_SCORES.get(asset_criticality.lower(), 0.5)
    ti_norm = 1.0 if threat_intel_match else 0.0
    freq_norm = min(1.0, max(0.0, float(event_frequency) / 10.0))
    ev_norm = max(0.0, min(1.0, float(evidence_quality)))

    signals = {
        "event_severity": sev_norm,
        "ml_anomaly_score": ml_norm,
        "rule_confidence": rule_norm,
        "asset_criticality": asset_norm,
        "threat_intel_match": ti_norm,
        "event_frequency": freq_norm,
        "evidence_quality": ev_norm,
    }

    factors: list[dict[str, Any]] = []
    weighted_sum = 0.0
    for k, val in signals.items():
        weight = w.get(k, 0.0) / total_w
        contribution = round(val * weight * 100.0, 2)
        weighted_sum += contribution
        factors.append(
            {
                "factor": k,
                "raw_normalized": round(val, 3),
                "weight": round(weight, 3),
                "contribution_points": contribution,
            }
        )

    risk_score = round(max(0.0, min(100.0, weighted_sum)), 2)
    if risk_score >= 80:
        risk_category = "critical"
    elif risk_score >= 60:
        risk_category = "high"
    elif risk_score >= 35:
        risk_category = "medium"
    else:
        risk_category = "low"

    # Confidence measures evidence & signal certainty, independent of severity/criticality
    confidence_score = round(max(0.1, min(0.99, 0.4 * ev_norm + 0.35 * rule_norm + 0.25 * (1.0 if threat_intel_match else ml_norm))), 3)
    confidence_level = "high" if confidence_score >= 0.78 else "medium" if confidence_score >= 0.5 else "low"

    top_factors = sorted(factors, key=lambda x: x["contribution_points"], reverse=True)[:3]
    top_text = ", ".join(f"{f['factor']} (+{f['contribution_points']} pts)" for f in top_factors)
    explanation = (
        f"Risk {risk_score}/100 ({risk_category}) with {confidence_level} confidence ({confidence_score:.2f}). "
        f"Primary drivers: {top_text}."
    )

    return RiskAssessment(
        risk_score=risk_score,
        risk_category=risk_category,
        confidence_level=confidence_level,
        confidence_score=confidence_score,
        scoring_version=scoring_version,
        contributing_factors=factors,
        explanation=explanation,
    )
