from __future__ import annotations

from typing import Any

import numpy as np
from scipy.stats import ks_2samp

from ml.datasets.synthetic import FEATURE_COLUMNS


def compute_psi(expected: np.ndarray, actual: np.ndarray, bins: int = 10) -> float:
    quantiles = np.linspace(0, 100, bins + 1)
    edges = np.unique(np.percentile(expected, quantiles))
    if len(edges) < 3:
        return 0.0
    exp_counts, _ = np.histogram(expected, bins=edges)
    act_counts, _ = np.histogram(actual, bins=edges)
    exp_pct = np.clip(exp_counts / max(1, len(expected)), 1e-4, 1.0)
    act_pct = np.clip(act_counts / max(1, len(actual)), 1e-4, 1.0)
    return float(np.sum((act_pct - exp_pct) * np.log(act_pct / exp_pct)))


def evaluate_data_drift(reference_rows: np.ndarray, current_rows: np.ndarray) -> dict[str, Any]:
    """Computes per-feature PSI and KS test drift without touching training state."""
    feature_drift: list[dict[str, Any]] = []
    max_psi = 0.0
    drifted_features: list[str] = []

    for idx, fname in enumerate(FEATURE_COLUMNS):
        ref_col = reference_rows[:, idx]
        cur_col = current_rows[:, idx]
        psi = round(compute_psi(ref_col, cur_col), 4)
        ks_stat, p_val = ks_2samp(ref_col, cur_col)
        status = "drifted" if psi >= 0.25 else "warning" if psi >= 0.1 else "stable"
        if status == "drifted":
            drifted_features.append(fname)
        max_psi = max(max_psi, psi)
        feature_drift.append(
            {
                "feature": fname,
                "psi": psi,
                "ks_statistic": round(float(ks_stat), 4),
                "ks_p_value": round(float(p_val), 4),
                "status": status,
            }
        )

    return {
        "overall_status": "drift_detected" if drifted_features else "healthy",
        "max_psi": round(max_psi, 4),
        "drifted_features": drifted_features,
        "features": feature_drift,
    }
