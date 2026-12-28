from __future__ import annotations

import ipaddress
from typing import Any
from urllib.parse import urlparse

from sentinelx_api.core.config import Settings

EXTERNAL_TI_ALLOWLIST_HOSTS = {
    "api.abuseipdb.com",
    "www.virustotal.com",
    "otx.alienvault.com",
}


def validate_external_ti_url(url: str) -> bool:
    """Prevents SSRF against loopback, RFC1918 private subnets, and cloud metadata IPs."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    host = parsed.hostname.lower()
    if host in {"localhost", "127.0.0.1", "0.0.0.0", "::1", "169.254.169.254"}:
        return False
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return False
    except ValueError:
        pass
    return True


def provider_statuses(settings: Settings) -> list[dict[str, Any]]:
    """Reports configuration status cleanly without ever returning secret API keys."""
    return [
        {
            "provider_type": "abuseipdb",
            "name": "AbuseIPDB",
            "configured": bool(settings.abuseipdb_api_key),
            "enabled": bool(settings.abuseipdb_api_key),
            "rate_limit_per_min": 60,
            "license_note": "Subject to AbuseIPDB API subscription & rate limits.",
        },
        {
            "provider_type": "virustotal",
            "name": "VirusTotal v3",
            "configured": bool(settings.virustotal_api_key),
            "enabled": bool(settings.virustotal_api_key),
            "rate_limit_per_min": 4,
            "license_note": "Public API limited to non-commercial 4 req/min.",
        },
        {
            "provider_type": "alienvault_otx",
            "name": "AlienVault OTX",
            "configured": bool(settings.alienvault_otx_api_key),
            "enabled": bool(settings.alienvault_otx_api_key),
            "rate_limit_per_min": 60,
            "license_note": "Requires valid OTX DirectConnect API key.",
        },
        {
            "provider_type": "misp",
            "name": "MISP Threat Sharing",
            "configured": bool(settings.misp_url and settings.misp_api_key and validate_external_ti_url(settings.misp_url)),
            "enabled": bool(settings.misp_url and settings.misp_api_key),
            "rate_limit_per_min": 120,
            "license_note": "Self-hosted or partner MISP instance.",
        },
        {
            "provider_type": "stix_taxii",
            "name": "STIX / TAXII 2.1 Feed",
            "configured": bool(settings.taxii_server_url and validate_external_ti_url(settings.taxii_server_url)),
            "enabled": bool(settings.taxii_server_url),
            "rate_limit_per_min": 30,
            "license_note": "TAXII 2.1 compliant threat feeds.",
        },
    ]
