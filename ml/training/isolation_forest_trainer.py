from __future__ import annotations

from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from ml.datasets.synthetic import FEATURE_COLUMNS, generate_synthetic_telemetry


def train_isolation_forest(
    *,
    artifact_dir: str | Path = "ml/models",
    n_samples: int = 800,
    contamination: float = 0.2,
    random_state: int = 42,
) -> dict[str, Any]:
    batch = generate_synthetic_telemetry(n_samples=n_samples, seed=random_state)
    df = batch.dataframe
    X = df[FEATURE_COLUMNS].to_numpy(dtype=np.float64)
    y = df["label"].to_numpy(dtype=int)

    # Split BEFORE scaling to prevent data leakage
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.25, stratify=y, random_state=random_state)
    scaler = StandardScaler()
    X_train_benign = X_train[y_train == 0]
    X_train_scaled = scaler.fit_transform(X_train_benign if len(X_train_benign) >= 20 else X_train)
    X_test_scaled = scaler.transform(X_test)

    model = IsolationForest(
        n_estimators=150,
        contamination=contamination,
        random_state=random_state,
        n_jobs=1,
    )
    model.fit(X_train_scaled)

    # Higher raw_score => more normal; invert so higher anomaly_score => more anomalous
    raw_scores = model.decision_function(X_test_scaled)
    anomaly_probs = 1.0 / (1.0 + np.exp(raw_scores * 6.0))
    preds = (model.predict(X_test_scaled) == -1).astype(int)

    metrics = {
        "precision": round(float(precision_score(y_test, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, preds, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, anomaly_probs)), 4),
        "test_samples": int(len(y_test)),
        "feature_means": [round(float(m), 4) for m in scaler.mean_],
        "feature_stds": [round(float(s), 4) for s in scaler.scale_],
        "note": "Anomalies represent statistical baseline deviations, NOT confirmed attacks.",
    }

    out_dir = Path(artifact_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    artifact_path = out_dir / "isolation_forest_v1.joblib"
    joblib.dump({"scaler": scaler, "model": model, "features": FEATURE_COLUMNS}, artifact_path)

    return {
        "algorithm": "isolation_forest",
        "version": "1.0.0",
        "artifact_path": str(artifact_path),
        "dataset_rows": n_samples,
        "metrics": metrics,
        "reference_features": X_test[:100].tolist(),
    }


def predict_isolation_forest(feature_dict: dict[str, float], artifact_path: str | Path = "ml/models/isolation_forest_v1.joblib") -> dict[str, Any]:
    path = Path(artifact_path)
    if not path.exists():
        train_isolation_forest(artifact_dir=path.parent)
    bundle = joblib.load(path)
    scaler: StandardScaler = bundle["scaler"]
    model: IsolationForest = bundle["model"]
    x = np.array([[float(feature_dict.get(c, 0.0)) for c in FEATURE_COLUMNS]], dtype=np.float64)
    x_scaled = scaler.transform(x)
    raw = float(model.decision_function(x_scaled)[0])
    anomaly_score = float(1.0 / (1.0 + np.exp(raw * 6.0)))
    is_anomalous = bool(model.predict(x_scaled)[0] == -1)

    z_devs = np.abs(x_scaled[0])
    top_idx = np.argsort(z_devs)[::-1][:4]
    contribs = [
        {"feature": FEATURE_COLUMNS[int(i)], "z_deviation": round(float(z_devs[int(i)]), 3), "value": round(float(x[0, int(i)]), 3)}
        for i in top_idx
    ]
    return {
        "algorithm": "isolation_forest",
        "prediction_label": "baseline_anomaly" if is_anomalous else "within_baseline",
        "anomaly_score": round(anomaly_score, 4),
        "normalized_risk_score": round(anomaly_score * 100.0, 2),
        "confidence": round(min(0.95, max(0.35, 0.55 + abs(anomaly_score - 0.5))), 3),
        "epistemic_level": "ml_prediction",
        "feature_contributions": contribs,
        "explanation": "Statistical outlier relative to asset telemetry baseline; analyst validation required.",
    }
