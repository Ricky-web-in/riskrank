"""Asset and host identity extraction from ReconForge JSONL records."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

from riskrank.models import SUPPORTED_SOURCE_TOOLS

_HOST_LIKE = re.compile(r"^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$", re.IGNORECASE)
_INTERESTING_HOST = re.compile(
    r"(admin|api|auth|dev|internal|staging|test|vpn|jenkins|grafana|kibana|"
    r"gitlab|jira|portal|dashboard|console|mgmt|manage|backup)",
    re.IGNORECASE,
)
_INTERESTING_PATH = re.compile(
    r"(admin|api|auth|login|graphql|swagger|oauth|saml|\.env|backup|config|debug|"
    r"internal|staging|actuator|metrics|health)",
    re.IGNORECASE,
)


def infer_tool_name(record: dict[str, Any]) -> str:
    """Return tool name from record or infer from shape."""
    tool = str(record.get("tool", "")).strip().lower()
    if tool in SUPPORTED_SOURCE_TOOLS:
        return tool
    if "hostname" in record and "records" in record:
        return "dnsforge"
    return tool


def _clean_host(host: str) -> str:
    host = host.strip().lower().rstrip(".")
    if host.startswith("[") and "]" in host:
        return host
    if ":" in host and not host.startswith("["):
        host = host.rsplit(":", 1)[0]
    return host


def host_from_url(url: str) -> str:
    if not url:
        return ""
    parsed = urlparse(url if "://" in url else f"https://{url}")
    host = parsed.hostname or ""
    return _clean_host(host)


def normalize_asset_url(url: str) -> str:
    """Canonical asset string for grouping (scheme + host + path, no query/fragment)."""
    url = url.strip()
    if not url:
        return ""
    if "://" not in url:
        url = f"https://{url}"
    parsed = urlparse(url)
    if not parsed.hostname:
        return url.rstrip("/")
    scheme = (parsed.scheme or "https").lower()
    host = _clean_host(parsed.hostname)
    port = parsed.port
    netloc = host
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{host}:{port}"
    path = parsed.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    return f"{scheme}://{netloc}{path}"


def extract_asset_identity(record: dict[str, Any]) -> tuple[str, str]:
    """
    Derive (asset, host) from a source JSONL object.

    Asset is a URL-like identifier when possible; otherwise the hostname.
    """
    for key in ("url", "final_url", "file_url", "base_url", "target", "endpoint"):
        value = str(record.get(key, "")).strip()
        if value:
            if key in {"base_url", "target"} and not value.startswith(("http://", "https://")):
                if _HOST_LIKE.match(value):
                    host = _clean_host(value)
                    return host, host
            asset = normalize_asset_url(value)
            host = host_from_url(asset or value)
            if asset or host:
                return asset or host, host

    hostname = str(record.get("hostname", "")).strip()
    if hostname:
        host = _clean_host(hostname)
        return host, host

    host_field = str(record.get("host", "")).strip()
    if host_field:
        host = _clean_host(host_field)
        return host, host

    input_value = str(record.get("input", "")).strip()
    if input_value:
        if input_value.startswith(("http://", "https://")):
            asset = normalize_asset_url(input_value)
            return asset, host_from_url(asset)
        if _HOST_LIKE.match(input_value):
            host = _clean_host(input_value)
            return host, host

    source = str(record.get("source", "")).strip()
    if source.startswith(("http://", "https://")):
        asset = normalize_asset_url(source)
        return asset, host_from_url(asset)

    return "", ""


def asset_for_grouping(asset: str, host: str, group_by: str) -> tuple[str, str]:
    """Return display asset/host for the chosen grouping mode."""
    if group_by == "host":
        key = host or asset
        return key, key
    return asset or host, host or asset


def interesting_host_label(host: str) -> bool:
    return bool(host and _INTERESTING_HOST.search(host))


def interesting_path_label(text: str) -> bool:
    return bool(text and _INTERESTING_PATH.search(text))
