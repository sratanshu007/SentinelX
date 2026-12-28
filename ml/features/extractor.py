from __future__ import annotations

import math
from typing import Any

from ml.datasets.synthetic import FEATURE_COLUMNS


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 4)


def extract_features_from_event(
    *,
    bytes_in: int = 0,
    bytes_out: int = 0,
    protocol: str | None = None,
    hour_of_day: int = 12,
    normalized_payload: dict[str, Any] | None = None,
    recent_event_count: int = 1,
    asset_risk_baseline: float = 15.0,
) -> dict[str, float]:
    payload = normalized_payload or {}
    query = str(payload.get("query", payload.get("domain", "")))
    dns_entropy = float(payload.get("dns_entropy") or (shannon_entropy(query) if query else 2.4))
    failed_auth = float(payload.get("failed_count", 0) or 0)
    unique_dest = float(payload.get("unique_dest_count", max(1, min(50, recent_event_count))) or 1)
    conn_freq = float(payload.get("connection_count", max(1, recent_event_count * 4)) or 1)
    proto_tcp = 1.0 if (protocol or "TCP").upper() == "TCP" else 0.25
    baseline_dev = float(payload.get("baseline_deviation") or max(0.1, round((asset_risk_baseline / 25.0) + (bytes_out / 5_000_000.0), 3)))

    vec = {
        "connection_frequency": float(conn_freq),
        "bytes_in": float(max(0, bytes_in)),
        "bytes_out": float(max(0, bytes_out)),
        "unique_dest_count": float(unique_dest),
        "protocol_tcp_ratio": float(proto_tcp),
        "hour_of_day": float(max(0, min(23, hour_of_day))),
        "failed_auth_count": float(failed_auth),
        "dns_query_entropy": float(dns_entropy),
        "asset_baseline_deviation": float(baseline_dev),
    }
    return {k: vec[k] for k in FEATURE_COLUMNS}
