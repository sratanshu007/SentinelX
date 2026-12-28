from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import numpy as np
import pandas as pd

FEATURE_COLUMNS = [
    "connection_frequency",
    "bytes_in",
    "bytes_out",
    "unique_dest_count",
    "protocol_tcp_ratio",
    "hour_of_day",
    "failed_auth_count",
    "dns_query_entropy",
    "asset_baseline_deviation",
]

RESEARCH_DATASET_CATALOG: dict[str, dict[str, str]] = {
    "CIC-IDS2017": {
        "license_notice": "Canadian Institute for Cybersecurity academic/research license; download directly from UNB CIC before use.",
        "expected_format": "CSV flow telemetry (Flow Duration, Total Fwd Packets, Destination Port, Label)",
        "adapter_status": "schema_adapter_ready",
    },
    "CSE-CIC-IDS2018": {
        "license_notice": "AWS Open Data / CIC research dataset; verify redistribution terms prior to redistribution.",
        "expected_format": "CSV flow logs mapped to SentinelX 9-feature telemetry schema",
        "adapter_status": "schema_adapter_ready",
    },
    "UNSW-NB15": {
        "license_notice": "UNSW Canberra Cyber academic research license; cite Moustafa & Slay (2015).",
        "expected_format": "CSV network flows (sbytes, dbytes, ct_srv_dst, attack_cat, label)",
        "adapter_status": "schema_adapter_ready",
    },
    "TON_IoT": {
        "license_notice": "UNSW Canberra ToN_IoT research dataset; non-commercial academic/evaluation use unless separately licensed.",
        "expected_format": "CSV telemetry (src_bytes, dst_bytes, dns_qclass, label, type)",
        "adapter_status": "schema_adapter_ready",
    },
}


@dataclass
class SyntheticTelemetryBatch:
    dataframe: pd.DataFrame
    is_synthetic: bool = True
    label_notice: str = "SYNTHETIC_DEMO_DATA — generated solely for development and model testing, not live attack traffic."


def generate_synthetic_telemetry(n_samples: int = 800, seed: int = 42, malicious_ratio: float = 0.22) -> SyntheticTelemetryBatch:
    """Generates reproducible, clearly labeled synthetic SOC telemetry with realistic class overlap."""
    rng = np.random.default_rng(seed)
    n_mal = max(20, int(n_samples * malicious_ratio))
    n_ben = max(40, n_samples - n_mal)

    benign = pd.DataFrame(
        {
            "connection_frequency": rng.gamma(shape=3.0, scale=8.0, size=n_ben),
            "bytes_in": rng.lognormal(mean=8.2, sigma=0.7, size=n_ben),
            "bytes_out": rng.lognormal(mean=7.6, sigma=0.75, size=n_ben),
            "unique_dest_count": rng.poisson(lam=4.0, size=n_ben).astype(float),
            "protocol_tcp_ratio": rng.beta(a=6.0, b=2.0, size=n_ben),
            "hour_of_day": rng.normal(loc=13.5, scale=3.8, size=n_ben).clip(0, 23),
            "failed_auth_count": rng.poisson(lam=0.35, size=n_ben).astype(float),
            "dns_query_entropy": rng.normal(loc=2.5, scale=0.45, size=n_ben).clip(0.5, 4.8),
            "asset_baseline_deviation": rng.gamma(shape=2.0, scale=0.4, size=n_ben),
            "label": np.zeros(n_ben, dtype=int),
            "is_synthetic": True,
        }
    )

    malicious = pd.DataFrame(
        {
            "connection_frequency": rng.gamma(shape=5.5, scale=18.0, size=n_mal),
            "bytes_in": rng.lognormal(mean=9.0, sigma=0.9, size=n_mal),
            "bytes_out": rng.lognormal(mean=10.8, sigma=1.1, size=n_mal),
            "unique_dest_count": rng.poisson(lam=18.0, size=n_mal).astype(float),
            "protocol_tcp_ratio": rng.beta(a=3.5, b=3.0, size=n_mal),
            "hour_of_day": rng.choice([1, 2, 3, 4, 22, 23, 14, 15], size=n_mal).astype(float),
            "failed_auth_count": rng.poisson(lam=6.5, size=n_mal).astype(float),
            "dns_query_entropy": rng.normal(loc=4.05, scale=0.5, size=n_mal).clip(1.5, 5.2),
            "asset_baseline_deviation": rng.gamma(shape=4.5, scale=0.85, size=n_mal),
            "label": np.ones(n_mal, dtype=int),
            "is_synthetic": True,
        }
    )

    df = pd.concat([benign, malicious], ignore_index=True).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    return SyntheticTelemetryBatch(dataframe=df)


def adapt_research_dataset(dataset_name: str, raw_df: pd.DataFrame) -> dict[str, Any]:
    """Maps CIC-IDS2017 / UNSW-NB15 / TON_IoT columns into SentinelX features after checking dataset metadata."""
    info = RESEARCH_DATASET_CATALOG.get(dataset_name)
    if not info:
        raise ValueError(f"Unsupported research dataset {dataset_name}. Supported: {list(RESEARCH_DATASET_CATALOG)}")

    lower_cols = {c.lower().strip(): c for c in raw_df.columns}
    mapped = pd.DataFrame(index=raw_df.index)
    mapped["connection_frequency"] = pd.to_numeric(raw_df[lower_cols["total fwd packets"]], errors="coerce").fillna(1.0) if "total fwd packets" in lower_cols else 10.0
    mapped["bytes_in"] = pd.to_numeric(raw_df[lower_cols.get("sbytes", lower_cols.get("src_bytes", ""))], errors="coerce").fillna(512.0) if ("sbytes" in lower_cols or "src_bytes" in lower_cols) else 1024.0
    mapped["bytes_out"] = pd.to_numeric(raw_df[lower_cols.get("dbytes", lower_cols.get("dst_bytes", ""))], errors="coerce").fillna(512.0) if ("dbytes" in lower_cols or "dst_bytes" in lower_cols) else 1024.0
    mapped["unique_dest_count"] = pd.to_numeric(raw_df[lower_cols["ct_srv_dst"]], errors="coerce").fillna(2.0) if "ct_srv_dst" in lower_cols else 2.0
    mapped["protocol_tcp_ratio"] = 0.8
    mapped["hour_of_day"] = 12.0
    mapped["failed_auth_count"] = 0.0
    mapped["dns_query_entropy"] = 2.6
    mapped["asset_baseline_deviation"] = 1.0
    label_col = lower_cols.get("label")
    if label_col:
        mapped["label"] = (raw_df[label_col].astype(str).str.upper() != "BENIGN").astype(int)
        if raw_df[label_col].astype(str).isin(["0", "1"]).all():
            mapped["label"] = raw_df[label_col].astype(int)
    return {"dataset": dataset_name, "license_notice": info["license_notice"], "rows": len(mapped), "frame": mapped}
