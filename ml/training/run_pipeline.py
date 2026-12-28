from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import mlflow
import numpy as np

from ml.evaluation.drift import evaluate_data_drift
from ml.training.isolation_forest_trainer import train_isolation_forest
from ml.training.sequence_trainer import train_sequence_model
from ml.training.xgboost_trainer import train_xgboost_classifier


def log_mlflow_run(run_name: str, params: dict[str, Any], metrics: dict[str, Any], tracking_uri: str = "./mlruns") -> str | None:
    try:
        uri = tracking_uri
        if not uri.startswith(("http://", "https://", "file:")):
            uri = Path(tracking_uri).resolve().as_uri()
        mlflow.set_tracking_uri(uri)
        mlflow.set_experiment("SentinelX-SOC")
        with mlflow.start_run(run_name=run_name) as run:
            for k, v in params.items():
                mlflow.log_param(k, str(v)[:200])
            for k, v in metrics.items():
                if isinstance(v, (int, float)):
                    mlflow.log_metric(k, float(v))
            return run.info.run_id
    except Exception:
        return None


def run_all_trainings(artifact_dir: str | Path = "ml/models", tracking_uri: str = "./mlruns") -> dict[str, Any]:
    iso = train_isolation_forest(artifact_dir=artifact_dir)
    xgb = train_xgboost_classifier(artifact_dir=artifact_dir)
    seq = train_sequence_model(artifact_dir=artifact_dir)

    iso["mlflow_run_id"] = log_mlflow_run("isolation_forest_v1", {"algorithm": "isolation_forest"}, iso["metrics"], tracking_uri)
    xgb["mlflow_run_id"] = log_mlflow_run("xgboost_classifier_v1", {"algorithm": "xgboost"}, xgb["metrics"], tracking_uri)
    seq["mlflow_run_id"] = log_mlflow_run("pytorch_sequence_exp_v1", {"algorithm": "pytorch_sequence"}, seq["metrics"], tracking_uri)

    ref = np.asarray(xgb["reference_features"], dtype=float)
    drift = evaluate_data_drift(ref, ref + np.random.default_rng(7).normal(0, 0.05, size=ref.shape))
    manifest = {
        "isolation_forest": {k: v for k, v in iso.items() if k != "reference_features"},
        "xgboost": {k: v for k, v in xgb.items() if k != "reference_features"},
        "pytorch_sequence": seq,
        "baseline_drift": drift,
    }
    Path(artifact_dir).mkdir(parents=True, exist_ok=True)
    Path(artifact_dir, "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


if __name__ == "__main__":
    summary = run_all_trainings()
    print(json.dumps(summary, indent=2))
