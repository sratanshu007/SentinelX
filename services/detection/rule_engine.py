from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sentinelx_api.db.models import DetectionRule, SecurityEvent


@dataclass
class RuleMatch:
    rule: DetectionRule
    title: str
    severity: str
    confidence: float
    matched_reason: str
    evidence_fields: dict[str, Any]


DEFAULT_RULE_DEFINITIONS: list[dict[str, Any]] = [
    {
        "rule_key": "rule_auth_brute_force",
        "name": "Repeated Authentication Failures",
        "description": "Triggers on bursts of failed authentication attempts against SSH, VPN, or IAM endpoints.",
        "category": "credential_access",
        "severity": "high",
        "confidence": 0.88,
        "mitre_tactic": "TA0006 Credential Access",
        "condition_json": {"event_types": ["auth_failure", "ssh_failed_login", "iam_login_failed"], "min_failed_count": 5},
    },
    {
        "rule_key": "rule_suspicious_dns",
        "name": "Suspicious DNS Query Pattern",
        "description": "Flags high-entropy subdomains, unusually long TXT queries, or DNS tunneling indicators.",
        "category": "command_and_control",
        "severity": "high",
        "confidence": 0.82,
        "mitre_tactic": "TA0011 Command and Control",
        "condition_json": {"event_types": ["dns_query", "suspicious_dns"], "min_entropy": 3.6, "min_query_len": 45},
    },
    {
        "rule_key": "rule_unusual_volume",
        "name": "Unusual Connection / Transfer Volume",
        "description": "Detects excessive outbound bytes (>50 MB) or abnormal session spikes from an internal asset.",
        "category": "exfiltration",
        "severity": "high",
        "confidence": 0.84,
        "mitre_tactic": "TA0010 Exfiltration",
        "condition_json": {"min_bytes_out": 50_000_000, "min_conn_count": 250},
    },
    {
        "rule_key": "rule_unexpected_outbound",
        "name": "Unexpected Outbound External Traffic",
        "description": "Alerts when restricted internal/database servers initiate external outbound connections.",
        "category": "exfiltration",
        "severity": "critical",
        "confidence": 0.86,
        "mitre_tactic": "TA0010 Exfiltration",
        "condition_json": {"restricted_asset_prefixes": ["db-", "vault-", "core-"], "external_only": True},
    },
    {
        "rule_key": "rule_unusual_port",
        "name": "Unusual Port or Lateral Protocol Activity",
        "description": "Identifies unexpected traffic over administrative/C2 ports (4444, 1337, 3389, 5985, 6667).",
        "category": "lateral_movement",
        "severity": "medium",
        "confidence": 0.79,
        "mitre_tactic": "TA0008 Lateral Movement",
        "condition_json": {"suspicious_ports": [4444, 1337, 3389, 5985, 5986, 6667, 9001]},
    },
    {
        "rule_key": "rule_known_ioc_match",
        "name": "Known Threat Intelligence IOC Match",
        "description": "Correlates event source/destination IPs, domains, or hashes against verified Threat Intelligence records.",
        "category": "threat_intel",
        "severity": "critical",
        "confidence": 0.93,
        "mitre_tactic": "TA0011 Command and Control",
        "condition_json": {"match_ioc": True},
    },
    {
        "rule_key": "rule_unusual_access",
        "name": "Unusual Off-Hours Privileged Access Pattern",
        "description": "Detects privileged sessions or sudo escalation occurring during anomalous off-hours or new locations.",
        "category": "privilege_escalation",
        "severity": "medium",
        "confidence": 0.74,
        "mitre_tactic": "TA0004 Privilege Escalation",
        "condition_json": {"privileged_events": ["sudo_escalation", "admin_role_change", "impossible_travel", "privileged_login"]},
    },
]


def _is_external_ip(ip: str | None) -> bool:
    if not ip:
        return False
    return not (ip.startswith("10.") or ip.startswith("192.168.") or ip.startswith("127.") or ip.startswith("172.16."))


def evaluate_rules(
    event: SecurityEvent,
    rules: list[DetectionRule],
    *,
    recent_auth_failures: int = 0,
    ioc_matches: list[str] | None = None,
) -> list[RuleMatch]:
    matches: list[RuleMatch] = []
    payload = event.normalized_payload or {}
    ioc_hits = ioc_matches or []

    for rule in rules:
        if rule.enabled is False:
            continue
        cond = rule.condition_json or {}
        key = rule.rule_key

        if key == "rule_auth_brute_force" or "min_failed_count" in cond:
            types = set(cond.get("event_types", ["auth_failure"]))
            min_fails = int(cond.get("min_failed_count", 5))
            failed_in_payload = int(payload.get("failed_count", 0) or 0)
            total_fails = max(recent_auth_failures, failed_in_payload)
            if event.event_type in types and (total_fails >= min_fails or event.severity in {"high", "critical"}):
                matches.append(
                    RuleMatch(
                        rule=rule,
                        title=f"{rule.name} ({event.username or event.source_ip or 'unknown actor'})",
                        severity=rule.severity,
                        confidence=rule.confidence,
                        matched_reason=f"Observed {total_fails} authentication failure indicators on {event.event_type}",
                        evidence_fields={"failed_count": total_fails, "source_ip": event.source_ip, "username": event.username},
                    )
                )

        elif key == "rule_suspicious_dns" or "min_entropy" in cond:
            query = str(payload.get("query", payload.get("domain", "")))
            entropy = float(payload.get("dns_entropy", 0.0) or 0.0)
            if (event.event_type in set(cond.get("event_types", ["dns_query", "suspicious_dns"])) or query) and (
                entropy >= float(cond.get("min_entropy", 3.6)) or len(query) >= int(cond.get("min_query_len", 45))
            ):
                matches.append(
                    RuleMatch(
                        rule=rule,
                        title=f"{rule.name} ({query[:48] or event.source_ip})",
                        severity=rule.severity,
                        confidence=rule.confidence,
                        matched_reason=f"DNS entropy={entropy:.2f}, query_length={len(query)}",
                        evidence_fields={"query": query, "dns_entropy": entropy},
                    )
                )

        elif key == "rule_unusual_volume" or "min_bytes_out" in cond:
            min_bytes = int(cond.get("min_bytes_out", 50_000_000))
            min_conns = int(cond.get("min_conn_count", 250))
            conn_count = int(payload.get("connection_count", 0) or 0)
            if event.bytes_out >= min_bytes or conn_count >= min_conns:
                matches.append(
                    RuleMatch(
                        rule=rule,
                        title=f"{rule.name} ({event.asset_name or event.source_ip})",
                        severity=rule.severity,
                        confidence=rule.confidence,
                        matched_reason=f"bytes_out={event.bytes_out}, connection_count={conn_count}",
                        evidence_fields={"bytes_out": event.bytes_out, "connection_count": conn_count},
                    )
                )

        elif key == "rule_unexpected_outbound" or "restricted_asset_prefixes" in cond:
            prefixes = tuple(cond.get("restricted_asset_prefixes", ["db-", "vault-", "core-"]))
            asset = (event.asset_name or "").lower()
            if asset.startswith(prefixes) and _is_external_ip(event.destination_ip):
                matches.append(
                    RuleMatch(
                        rule=rule,
                        title=f"{rule.name} ({event.asset_name} -> {event.destination_ip})",
                        severity=rule.severity,
                        confidence=rule.confidence,
                        matched_reason=f"Restricted tier asset {event.asset_name} initiated outbound flow to {event.destination_ip}",
                        evidence_fields={"asset_name": event.asset_name, "destination_ip": event.destination_ip},
                    )
                )

        elif key == "rule_unusual_port" or "suspicious_ports" in cond:
            ports = set(int(p) for p in cond.get("suspicious_ports", []))
            if event.destination_port is not None and event.destination_port in ports:
                matches.append(
                    RuleMatch(
                        rule=rule,
                        title=f"{rule.name} (port {event.destination_port})",
                        severity=rule.severity,
                        confidence=rule.confidence,
                        matched_reason=f"Traffic observed on flagged port {event.destination_port}/{event.protocol or 'tcp'}",
                        evidence_fields={"destination_port": event.destination_port, "protocol": event.protocol},
                    )
                )

        elif (key == "rule_known_ioc_match" or cond.get("match_ioc")) and ioc_hits:
            matches.append(
                RuleMatch(
                    rule=rule,
                    title=f"{rule.name} ({ioc_hits[0]})",
                    severity=rule.severity,
                    confidence=rule.confidence,
                    matched_reason=f"Event matched threat intelligence indicator(s): {', '.join(ioc_hits)}",
                    evidence_fields={"matched_indicators": ioc_hits},
                )
            )

        elif key == "rule_unusual_access" or "privileged_events" in cond:
            priv = set(cond.get("privileged_events", []))
            hour = event.event_timestamp.hour
            if event.event_type in priv or (bool(payload.get("is_privileged")) and (hour < 6 or hour >= 22)):
                matches.append(
                    RuleMatch(
                        rule=rule,
                        title=f"{rule.name} ({event.username or 'unknown'})",
                        severity=rule.severity,
                        confidence=rule.confidence,
                        matched_reason=f"Privileged activity {event.event_type} at UTC hour {hour}",
                        evidence_fields={"username": event.username, "event_type": event.event_type, "utc_hour": hour},
                    )
                )

    return matches
