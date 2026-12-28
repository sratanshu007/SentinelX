from __future__ import annotations

from pathlib import Path
from typing import Any

import numpy as np
import torch
from sklearn.metrics import f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split
from torch import nn
from torch.utils.data import DataLoader, TensorDataset

from ml.datasets.synthetic import FEATURE_COLUMNS


class SequenceAnomalyGRU(nn.Module):
    """[EXPERIMENTAL] PyTorch GRU classifier over sliding sequences of normalized security events."""

    def __init__(self, input_dim: int = len(FEATURE_COLUMNS), hidden_dim: int = 24) -> None:
        super().__init__()
        self.gru = nn.GRU(input_dim, hidden_dim, batch_first=True)
        self.head = nn.Linear(hidden_dim, 1)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        out, _ = self.gru(x)
        last = out[:, -1, :]
        return self.head(last).squeeze(-1)


def _generate_synthetic_sequences(n_sequences: int = 320, seq_len: int = 6, seed: int = 42) -> tuple[np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    X = rng.normal(loc=0.0, scale=0.6, size=(n_sequences, seq_len, len(FEATURE_COLUMNS))).astype(np.float32)
    y = np.zeros(n_sequences, dtype=np.float32)
    n_pos = n_sequences // 4
    # Escalating behavioral pattern across sequence steps (auth failures -> lateral port -> outbound volume)
    for i in range(n_pos):
        X[i, :, 6] += np.linspace(0.6, 2.5, seq_len)  # failed auth escalation
        X[i, -2:, 2] += 2.2  # outbound byte surge
        X[i, -1, 8] += 2.0  # asset deviation jump
        y[i] = 1.0
    perm = rng.permutation(n_sequences)
    return X[perm], y[perm]


def train_sequence_model(
    *,
    artifact_dir: str | Path = "ml/models",
    n_sequences: int = 320,
    epochs: int = 12,
    random_state: int = 42,
) -> dict[str, Any]:
    torch.manual_seed(random_state)
    X, y = _generate_synthetic_sequences(n_sequences=n_sequences, seed=random_state)
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.25, stratify=y, random_state=random_state)

    mean = X_train.mean(axis=(0, 1), keepdims=True)
    std = np.clip(X_train.std(axis=(0, 1), keepdims=True), 1e-4, None)
    X_train_n = (X_train - mean) / std
    X_test_n = (X_test - mean) / std

    ds = TensorDataset(torch.from_numpy(X_train_n), torch.from_numpy(y_train))
    loader = DataLoader(ds, batch_size=32, shuffle=True)

    model = SequenceAnomalyGRU()
    opt = torch.optim.Adam(model.parameters(), lr=0.01)
    loss_fn = nn.BCEWithLogitsLoss()

    model.train()
    for _ in range(epochs):
        for bx, by in loader:
            opt.zero_grad()
            logits = model(bx)
            loss = loss_fn(logits, by)
            loss.backward()
            opt.step()

    model.eval()
    with torch.no_grad():
        logits = model(torch.from_numpy(X_test_n))
        probs = torch.sigmoid(logits).numpy()
    preds = (probs >= 0.5).astype(int)
    y_test_int = y_test.astype(int)

    metrics = {
        "experimental": True,
        "precision": round(float(precision_score(y_test_int, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test_int, preds, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test_int, preds, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_test_int, probs)), 4),
        "held_out_sequences": int(len(y_test_int)),
        "note": "EXPERIMENTAL PyTorch GRU behavioral sequence detector; do not promote without validation.",
    }

    out_dir = Path(artifact_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    ckpt_path = out_dir / "pytorch_sequence_exp_v1.pt"
    torch.save({"state_dict": model.state_dict(), "mean": mean, "std": std}, ckpt_path)

    return {
        "algorithm": "pytorch_sequence",
        "version": "0.1.0-experimental",
        "artifact_path": str(ckpt_path),
        "dataset_rows": n_sequences,
        "metrics": metrics,
        "is_experimental": True,
    }


def predict_sequence(sequence_features: list[dict[str, float]], artifact_path: str | Path = "ml/models/pytorch_sequence_exp_v1.pt") -> dict[str, Any]:
    path = Path(artifact_path)
    if not path.exists():
        train_sequence_model(artifact_dir=path.parent)
    ckpt = torch.load(path, map_location="cpu", weights_only=False)
    model = SequenceAnomalyGRU()
    model.load_state_dict(ckpt["state_dict"])
    model.eval()

    rows = sequence_features or [{}]
    while len(rows) < 6:
        rows = [rows[0]] + rows
    rows = rows[-6:]
    arr = np.array([[[float(r.get(c, 0.0)) for c in FEATURE_COLUMNS] for r in rows]], dtype=np.float32)
    arr_n = (arr - ckpt["mean"]) / ckpt["std"]

    with torch.no_grad():
        prob = float(torch.sigmoid(model(torch.from_numpy(arr_n))).item())

    return {
        "algorithm": "pytorch_sequence",
        "experimental": True,
        "prediction_label": "sequence_escalation_pattern" if prob >= 0.5 else "sequence_normal",
        "anomaly_score": round(prob, 4),
        "normalized_risk_score": round(prob * 100.0, 2),
        "confidence": round(min(0.85, max(0.35, abs(prob - 0.5) * 1.4 + 0.45)), 3),
        "epistemic_level": "ml_prediction",
        "explanation": "[EXPERIMENTAL] PyTorch GRU behavioral sequence inference.",
    }
