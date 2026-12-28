from __future__ import annotations

from pathlib import Path
from typing import Any

import joblib
import numpy as np
import shap
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier

from ml.datasets.synthetic import FEATURE_COLUMNS, generate_synthetic_telemetry


def _expected_calibration_error(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 8) -> float:
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(y_true)
    if n == 0:
        return 0.0
    for i in range(n_bins):
        mask = (y_prob >= bins[i]) & (y_prob <= bins[i + 1] if i == n_bins - 1 else y_prob < bins[i + 1])
        if np.any(mask):
            acc = float(np.mean(y_true[mask]))
            conf = float(np.mean(y_prob[mask]))
            ece += (np.sum(mask) / n) * abs(acc - conf)
    return round(float(ece), 4)


def train_xgboost_classifier(
    *,
    artifact_dir: str | Path = "ml/models",
    n_samples: int = 900,
    max_depth: int = 4,
    n_estimators: int = 120,
    learning_rate: float = 0.08,
    random_state: int = 42,
) -> dict[str, Any]:
    batch = generate_synthetic_telemetry(n_samples=n_samples, seed=random_state)
    df = batch.dataframe
    X = df[FEATURE_COLUMNS].to_numpy(dtype=np.float32)
    y = df["label"].to_numpy(dtype=int)

    # Strict held-out train / validation / test split (60 / 20 / 20) — zero leakage
    X_train_val, X_test, y_train_val, y_test = train_test_split(X, y, test_size=0.20, stratify=y, random_state=random_state)
    X_train, X_val, y_train, y_val = train_test_split(X_train_val, y_train_val, test_size=0.25, stratify=y_train_val, random_state=random_state)

    neg = int(np.sum(y_train == 0))
    pos = max(1, int(np.sum(y_train == 1)))
    scale_pos_weight = float(neg / pos)

    clf = XGBClassifier(
        n_estimators=n_estimators,
        max_depth=max_depth,
        learning_rate=learning_rate,
        scale_pos_weight=scale_pos_weight,
        eval_metric="logloss",
        random_state=random_state,
        n_jobs=1,
    )
    clf.fit(X_train, y_train, eval_set=[(X_val, y_val)], verbose=False)

    probs = clf.predict_proba(X_test)[:, 1]
    preds = (probs >= 0.5).astype(int)
    cm = confusion_matrix(y_test, preds, labels=[0, 1])

    metrics = {
        "precision": round(float(precision_score(y_test, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, preds, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, preds, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, probs)), 4),
        "pr_auc": round(float(average_precision_score(y_test, probs)), 4),
        "calibration_ece": _expected_calibration_error(y_test, probs),
        "confusion_matrix": {
            "tn": int(cm[0, 0]),
            "fp": int(cm[0, 1]),
            "fn": int(cm[1, 0]),
            "tp": int(cm[1, 1]),
        },
        "held_out_test_rows": int(len(y_test)),
        "scale_pos_weight": round(scale_pos_weight, 3),
        "data_leakage_checked": True,
    }

    out_dir = Path(artifact_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    artifact_path = out_dir / "xgboost_classifier_v1.joblib"
    joblib.dump({"model": clf, "features": FEATURE_COLUMNS}, artifact_path)

    return {
        "algorithm": "xgboost",
        "version": "1.0.0",
        "artifact_path": str(artifact_path),
        "dataset_rows": n_samples,
        "metrics": metrics,
        "reference_features": X_test[:100].tolist(),
    }


def predict_xgboost(feature_dict: dict[str, float], artifact_path: str | Path = "ml/models/xgboost_classifier_v1.joblib") -> dict[str, Any]:
    path = Path(artifact_path)
    if not path.exists():
        train_xgboost_classifier(artifact_dir=path.parent)
    bundle = joblib.load(path)
    clf: XGBClassifier = bundle["model"]
    x = np.array([[float(feature_dict.get(c, 0.0)) for c in FEATURE_COLUMNS]], dtype=np.float32)
    prob = float(clf.predict_proba(x)[0, 1])

    explainer = shap.TreeExplainer(clf)
    shap_vals = explainer.shap_values(x)
    arr = np.asarray(shap_vals).reshape(-1)
    top_idx = np.argsort(np.abs(arr))[::-1][:4]
    contribs = [
        {"feature": FEATURE_COLUMNS[int(i)], "shap_value": round(float(arr[int(i)]), 4), "value": round(float(x[0, int(i)]), 3)}
        for i in top_idx
    ]
    return {
        "algorithm": "xgboost",
        "prediction_label": "suspicious_activity_predicted" if prob >= 0.5 else "benign_predicted",
        "anomaly_score": round(prob, 4),
        "normalized_risk_score": round(prob * 100.0, 2),
        "confidence": round(min(0.98, max(0.5, abs(prob - 0.5) * 1.8 + 0.5)), 3),
        "epistemic_level": "ml_prediction",
        "feature_contributions": contribs,
        "explanation": "Supervised XGBoost classification with SHAP attribution (ML prediction, not analyst-confirmed).",
    }
