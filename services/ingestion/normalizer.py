from __future__ import annotations

import hashlib
import html
import json
import re
from datetime import datetime, timezone
from typing import Any

from pydantic import ValidationError

from sentinelx_api.schemas.common import EventIngestRequest, SeverityLevel

PROMPT_INJECTION_PATTERNS = re.compile(
    r"(ignore\s+(?:all\s+)?previous\s+instructions|system\s*prompt|execute\s+shell|rm\s+-rf|</?system>)",
    re.I,
)
SYSLOG_RE = re.compile(
    r"^(?:<\d+>)?(?P<ts>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w\-./]+)(?:\[\d+\])?:\s*(?P<msg>.*)$"
)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
USER_RE = re.compile(r"(?:user(?:name)?=|for\s+(?:invalid\s+user\s+)?|usr=)([A-Za-z0-9._\-@]+)", re.I)
PORT_RE = re.compile(r"(?:port|spt|dpt)=?\s*(\d{1,5})", re.I)


def sanitize_text(value: str | None, max_len: int = 1000) -> str:
    if not value:
        return ""
    cleaned = "".join(ch if (ch >= " " or ch in "\n\t") else " " for ch in str(value))
    cleaned = html.escape(cleaned[:max_len], quote=True)
    return cleaned.strip()


def sanitize_dict(data: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in list(data.items())[:64]:
        key = sanitize_text(str(k), 64)
        if isinstance(v, dict):
            out[key] = sanitize_dict(v)
        elif isinstance(v, list):
            out[key] = [sanitize_text(str(x), 300) if not isinstance(x, (int, float, bool)) else x for x in v[:32]]
        elif isinstance(v, (int, float, bool)) or v is None:
            out[key] = v
        else:
            out[key] = sanitize_text(str(v), 500)
    return out


def compute_idempotency_key(org_id: str, req: EventIngestRequest) -> str:
    if req.idempotency_key:
        return sanitize_text(req.idempotency_key, 128)
    ts = (req.event_timestamp or datetime.now(timezone.utc)).isoformat()
    raw = "|".join(
        [
            org_id,
            req.source,
            req.event_type,
            req.source_ip or "",
            req.destination_ip or "",
            str(req.destination_port or ""),
            req.asset_name or "",
            req.username or "",
            ts[:19],
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:40]


def normalize_event(org_id: str, req: EventIngestRequest) -> dict[str, Any]:
    ts = req.event_timestamp or datetime.now(timezone.utc)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    idem = compute_idempotency_key(org_id, req)
    payload = sanitize_dict(req.payload)
    excerpt = sanitize_text(req.raw_log or json.dumps(payload, default=str), 1000)
    if PROMPT_INJECTION_PATTERNS.search(excerpt):
        payload["_untrusted_instruction_marker"] = True
    return {
        "idempotency_key": idem,
        "event_timestamp": ts,
        "source": req.source,
        "event_type": sanitize_text(req.event_type, 120),
        "source_ip": sanitize_text(req.source_ip, 64) or None,
        "destination_ip": sanitize_text(req.destination_ip, 64) or None,
        "source_port": req.source_port,
        "destination_port": req.destination_port,
        "protocol": (sanitize_text(req.protocol, 24) or None),
        "asset_name": sanitize_text(req.asset_name, 160) or None,
        "username": sanitize_text(req.username, 128) or None,
        "severity": req.severity,
        "confidence": float(req.confidence),
        "geo_country": sanitize_text(req.geo_country, 8) or None,
        "geo_city": sanitize_text(req.geo_city, 80) or None,
        "bytes_in": int(req.bytes_in),
        "bytes_out": int(req.bytes_out),
        "is_synthetic": bool(req.is_synthetic),
        "normalized_payload": payload,
        "raw_excerpt": excerpt,
    }


def parse_raw_line(line: str, fmt: str) -> EventIngestRequest:
    text = line.strip()
    if not text:
        raise ValueError("Empty log line")

    if fmt == "json" or text.startswith("{"):
        try:
            obj = json.loads(text)
            if not isinstance(obj, dict):
                raise ValueError("JSON event must be an object")
            return EventIngestRequest.model_validate(obj)
        except (json.JSONDecodeError, ValidationError) as exc:
            raise ValueError(f"Invalid JSON log record: {exc}") from exc

    if fmt == "cef" or text.startswith("CEF:"):
        parts = text.split("|")
        if len(parts) < 8:
            raise ValueError("Malformed CEF line (expected >= 8 pipe fields)")
        sev_raw = parts[6].strip().lower()
        sev: SeverityLevel = (
            "critical"
            if sev_raw in {"9", "10", "critical"}
            else "high"
            if sev_raw in {"7", "8", "high"}
            else "medium"
            if sev_raw in {"4", "5", "6", "medium"}
            else "low"
        )
        ips = IP_RE.findall(parts[7])
        return EventIngestRequest(
            source="firewall",
            event_type=sanitize_text(parts[4] or parts[5] or "cef_event", 120),
            severity=sev,
            source_ip=ips[0] if len(ips) >= 1 else None,
            destination_ip=ips[1] if len(ips) >= 2 else None,
            raw_log=text,
            payload={"cef_vendor": parts[1], "cef_product": parts[2], "ext": parts[7][:400]},
        )

    if fmt in {"syslog", "zeek", "suricata"}:
        m = SYSLOG_RE.match(text)
        ips = IP_RE.findall(text)
        users = USER_RE.findall(text)
        ports = [int(p) for p in PORT_RE.findall(text) if int(p) <= 65535]
        lower = text.lower()
        event_type = (
            "auth_failure"
            if "failed password" in lower or "authentication failure" in lower
            else "suricata_alert"
            if fmt == "suricata"
            else "dns_query"
            if "dns" in lower or fmt == "zeek"
            else "syslog_message"
        )
        sev: SeverityLevel = (
            "high"
            if ("failed password" in lower or "alert" in lower or "blocked" in lower)
            else "medium"
            if "warn" in lower
            else "informational"
        )
        return EventIngestRequest(
            source="suricata" if fmt == "suricata" else "zeek" if fmt == "zeek" else "syslog",
            event_type=event_type,
            asset_name=m.group("host") if m else None,
            source_ip=ips[0] if len(ips) >= 1 else None,
            destination_ip=ips[1] if len(ips) >= 2 else None,
            destination_port=ports[0] if ports else None,
            username=users[0] if users else None,
            severity=sev,
            raw_log=text,
            payload={"parser": fmt, "process": m.group("proc") if m else fmt},
        )

    raise ValueError(f"Unsupported log format: {fmt}")
