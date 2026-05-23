"""Per-tool scoring rules; every point addition returns a SPEC-compliant ScoreReason."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from riskrank.models import ScoreReason
from riskrank.normalization import interesting_host_label, interesting_path_label

RuleFn = Callable[[dict[str, Any]], list[ScoreReason]]

_SEVERITY_POINTS = {
    "critical": 20,
    "high": 15,
    "medium": 8,
    "low": 3,
    "info": 1,
    "pass": 0,
    "warning": 5,
}

_TAG_POINTS: dict[str, int] = {
    "admin": 20,
    "auth": 12,
    "login": 12,
    "api": 10,
    "graphql": 12,
    "swagger": 12,
    "backup": 15,
    "config": 14,
    "interesting": 8,
    "parameterized": 6,
    "password-reset": 10,
    "signup": 6,
}


def _signal_name(raw: str) -> str:
    """Normalize a signal identifier to snake_case."""
    cleaned = re.sub(r"[^a-zA-Z0-9]+", "_", raw.strip().lower()).strip("_")
    return cleaned or "signal"


def _add(
    points: int,
    *,
    signal: str,
    source_tool: str,
    evidence: str,
) -> ScoreReason:
    return ScoreReason(
        signal=_signal_name(signal),
        points=points,
        source_tool=source_tool,
        evidence=evidence,
    )


def _finding_points(severity: str) -> int:
    return _SEVERITY_POINTS.get(severity.lower(), 1)


def score_webprobe(record: dict[str, Any]) -> list[ScoreReason]:
    reasons: list[ScoreReason] = []
    tool = "webprobe"
    if record.get("error"):
        return reasons

    status = int(record.get("status_code") or 0)
    if status in {401, 403}:
        reasons.append(
            _add(
                8,
                signal="auth_status",
                source_tool=tool,
                evidence=f"HTTP {status}",
            ),
        )
    elif 500 <= status < 600:
        reasons.append(
            _add(
                5,
                signal="server_error",
                source_tool=tool,
                evidence=f"HTTP {status}",
            ),
        )

    url = str(record.get("url") or record.get("final_url") or "")
    title = str(record.get("title") or "")
    if interesting_path_label(url) or interesting_path_label(title):
        reasons.append(
            _add(
                12,
                signal="interesting_keyword",
                source_tool=tool,
                evidence=f"url={url} title={title}".strip(),
            ),
        )

    host = str(record.get("url") or record.get("input") or "")
    if interesting_host_label(host):
        reasons.append(
            _add(
                10,
                signal="interesting_host",
                source_tool=tool,
                evidence=host,
            ),
        )

    redirects = record.get("redirect_chain") or []
    if isinstance(redirects, list) and len(redirects) > 2:
        reasons.append(
            _add(
                5,
                signal="redirect_chain",
                source_tool=tool,
                evidence=f"{len(redirects)} redirects",
            ),
        )

    server = str(record.get("server") or "").strip()
    if server and server.lower() not in {"", "unknown"}:
        reasons.append(
            _add(
                3,
                signal="server_disclosure",
                source_tool=tool,
                evidence=server,
            ),
        )

    return reasons


def score_urlsmith(record: dict[str, Any]) -> list[ScoreReason]:
    reasons: list[ScoreReason] = []
    tool = "urlsmith"
    if record.get("error"):
        return reasons

    tags = record.get("tags") or []
    if not isinstance(tags, list):
        return reasons

    seen_signals: set[str] = set()
    for tag in tags:
        tag_name = str(tag).lower()
        points = _TAG_POINTS.get(tag_name)
        if points is None:
            continue
        if tag_name == "admin":
            signal = "admin_path"
        else:
            signal = f"tag_{tag_name}"
        if signal in seen_signals:
            continue
        seen_signals.add(signal)
        reasons.append(
            _add(
                points,
                signal=signal,
                source_tool=tool,
                evidence=f"tag {tag_name}",
            ),
        )

    param_count = int(record.get("param_count") or 0)
    if param_count > 3:
        reasons.append(
            _add(
                8,
                signal="many_params",
                source_tool=tool,
                evidence=f"{param_count} query parameters",
            ),
        )

    path = str(record.get("path") or "")
    if interesting_path_label(path):
        reasons.append(
            _add(
                6,
                signal="interesting_path",
                source_tool=tool,
                evidence=path,
            ),
        )

    return reasons


def score_headerhawk(record: dict[str, Any]) -> list[ScoreReason]:
    reasons: list[ScoreReason] = []
    tool = "headerhawk"
    if record.get("error"):
        return reasons

    findings = record.get("findings") or []
    if not isinstance(findings, list):
        return reasons

    for finding in findings:
        if not isinstance(finding, dict):
            continue
        severity = str(finding.get("severity", "info")).lower()
        points = _finding_points(severity)
        if points <= 0:
            continue
        title = str(finding.get("title") or finding.get("check") or "finding")
        fid = str(finding.get("id") or finding.get("check") or title)
        reasons.append(
            _add(
                points,
                signal=f"header_{_signal_name(fid)}",
                source_tool=tool,
                evidence=f"{severity}: {title}",
            ),
        )

    return reasons


def score_sitefiles(record: dict[str, Any]) -> list[ScoreReason]:
    reasons: list[ScoreReason] = []
    tool = "sitefiles"
    if record.get("error"):
        return reasons

    file_type = str(record.get("file_type") or "")
    status = int(record.get("status_code") or 0)
    if status and status >= 400:
        return reasons

    items = record.get("items") or []
    item_count = len(items) if isinstance(items, list) else 0

    if file_type == "securitytxt" and status == 200:
        reasons.append(
            _add(5, signal="securitytxt", source_tool=tool, evidence="security.txt published"),
        )
    if file_type == "robots" and item_count > 0:
        reasons.append(
            _add(
                8,
                signal="robots_entries",
                source_tool=tool,
                evidence=f"{item_count} robots.txt entries",
            ),
        )
    if file_type in {"sitemap", "sitemap_index"} and item_count >= 20:
        reasons.append(
            _add(
                6,
                signal="sitemap_large",
                source_tool=tool,
                evidence=f"{item_count} sitemap URLs",
            ),
        )
    if file_type == "humanstxt" and status == 200:
        reasons.append(
            _add(3, signal="humanstxt", source_tool=tool, evidence="humans.txt present"),
        )

    metadata = record.get("metadata") or {}
    if isinstance(metadata, dict) and metadata.get("sensitive_paths"):
        reasons.append(
            _add(
                10,
                signal="sensitive_paths",
                source_tool=tool,
                evidence="robots metadata sensitive_paths",
            ),
        )

    return reasons


def score_wellscan(record: dict[str, Any]) -> list[ScoreReason]:
    reasons: list[ScoreReason] = []
    tool = "wellscan"
    if record.get("error"):
        return reasons

    endpoint = str(record.get("endpoint") or "")
    metadata_type = str(record.get("metadata_type") or "")
    status = int(record.get("status_code") or 0)

    sensitive_types = {
        "openid-configuration",
        "oauth-authorization-server",
        "jwks",
        "saml",
        "security.txt",
    }
    if metadata_type in sensitive_types or any(k in endpoint for k in ("openid", "oauth", "jwks", "saml")):
        reasons.append(
            _add(
                15,
                signal="sensitive_metadata",
                source_tool=tool,
                evidence=metadata_type or endpoint,
            ),
        )

    if status == 200 and endpoint:
        reasons.append(
            _add(
                8,
                signal="metadata_reachable",
                source_tool=tool,
                evidence=endpoint,
            ),
        )

    findings = record.get("findings") or []
    if isinstance(findings, list):
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            severity = str(finding.get("severity", "info")).lower()
            points = _finding_points(severity)
            if points <= 0:
                continue
            title = str(finding.get("title") or "wellscan finding")
            reasons.append(
                _add(
                    points,
                    signal="wellscan_finding",
                    source_tool=tool,
                    evidence=f"{severity}: {title}",
                ),
            )

    return reasons


def score_jswatch(record: dict[str, Any]) -> list[ScoreReason]:
    reasons: list[ScoreReason] = []
    tool = "jswatch"
    if record.get("error"):
        return reasons

    finding_type = str(record.get("type") or "")
    severity = str(record.get("severity") or "info").lower()

    type_points = {
        "secret": 25,
        "secret_like": 25,
        "graphql": 12,
        "api_path": 8,
        "websocket": 6,
        "source_map": 4,
    }
    if finding_type in type_points:
        reasons.append(
            _add(
                type_points[finding_type],
                signal=f"js_{finding_type}",
                source_tool=tool,
                evidence=str(record.get("normalized_value") or record.get("value") or finding_type),
            ),
        )

    if severity == "high":
        reasons.append(
            _add(15, signal="js_severity_high", source_tool=tool, evidence=severity),
        )
    elif severity == "warning":
        reasons.append(
            _add(5, signal="js_severity_warning", source_tool=tool, evidence=severity),
        )

    tags = record.get("tags") or []
    if isinstance(tags, list) and "api" in {str(t).lower() for t in tags}:
        reasons.append(
            _add(4, signal="js_api_tag", source_tool=tool, evidence="tag api"),
        )

    return reasons


def score_apilens(record: dict[str, Any]) -> list[ScoreReason]:
    reasons: list[ScoreReason] = []
    tool = "apilens"
    if record.get("error"):
        return reasons

    api_type = str(record.get("api_type") or "").lower()
    if api_type in {"openapi", "swagger", "graphql"}:
        reasons.append(
            _add(
                15,
                signal=f"api_type_{api_type}",
                source_tool=tool,
                evidence=api_type,
            ),
        )

    paths = record.get("paths") or []
    if isinstance(paths, list) and len(paths) > 10:
        reasons.append(
            _add(
                10,
                signal="api_many_paths",
                source_tool=tool,
                evidence=f"{len(paths)} paths",
            ),
        )

    findings = record.get("findings") or []
    if isinstance(findings, list):
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            severity = str(finding.get("severity", "info")).lower()
            points = _finding_points(severity)
            if points <= 0:
                continue
            title = str(finding.get("title") or "apilens finding")
            reasons.append(
                _add(
                    points,
                    signal="apilens_finding",
                    source_tool=tool,
                    evidence=f"{severity}: {title}",
                ),
            )

    return reasons


def score_cloudlens(record: dict[str, Any]) -> list[ScoreReason]:
    reasons: list[ScoreReason] = []
    tool = "cloudlens"
    if record.get("error"):
        return reasons

    provider = str(record.get("provider") or "unknown")
    confidence = float(record.get("confidence") or 0.0)
    if provider != "unknown" and confidence >= 0.7:
        reasons.append(
            _add(
                12,
                signal="cloud_provider",
                source_tool=tool,
                evidence=f"{provider} confidence={confidence:.2f}",
            ),
        )

    signals = record.get("signals") or []
    if isinstance(signals, list) and signals:
        reasons.append(
            _add(
                len(signals) * 2,
                signal="cloud_signals",
                source_tool=tool,
                evidence=", ".join(str(s) for s in signals[:5]),
            ),
        )

    http = record.get("http") or {}
    if isinstance(http, dict):
        indicators = http.get("body_indicators") or []
        if isinstance(indicators, list) and indicators:
            reasons.append(
                _add(
                    8,
                    signal="body_indicators",
                    source_tool=tool,
                    evidence=", ".join(str(i) for i in indicators[:5]),
                ),
            )

    findings = record.get("findings") or []
    if isinstance(findings, list):
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            severity = str(finding.get("severity", "info")).lower()
            points = _finding_points(severity)
            if points <= 0:
                continue
            title = str(finding.get("title") or "cloudlens finding")
            reasons.append(
                _add(
                    points,
                    signal="cloudlens_finding",
                    source_tool=tool,
                    evidence=f"{severity}: {title}",
                ),
            )

    return reasons


def score_dnsforge(record: dict[str, Any]) -> list[ScoreReason]:
    reasons: list[ScoreReason] = []
    tool = "dnsforge"
    if record.get("error"):
        return reasons

    hostname = str(record.get("hostname") or "")
    if interesting_host_label(hostname):
        reasons.append(
            _add(10, signal="interesting_host", source_tool=tool, evidence=hostname),
        )

    records_list = record.get("records") or []
    if isinstance(records_list, list):
        if len(records_list) > 5:
            reasons.append(
                _add(
                    5,
                    signal="many_dns_records",
                    source_tool=tool,
                    evidence=f"{len(records_list)} records",
                ),
            )
        types = {str(r.get("type", "")).upper() for r in records_list if isinstance(r, dict)}
        if "TXT" in types or "CNAME" in types:
            reasons.append(
                _add(4, signal="txt_or_cname", source_tool=tool, evidence=",".join(sorted(types))),
            )

    if record.get("wildcard") is True:
        reasons.append(
            _add(10, signal="wildcard_dns", source_tool=tool, evidence="wildcard detected"),
        )

    return reasons


TOOL_SCORERS: dict[str, RuleFn] = {
    "webprobe": score_webprobe,
    "urlsmith": score_urlsmith,
    "headerhawk": score_headerhawk,
    "sitefiles": score_sitefiles,
    "wellscan": score_wellscan,
    "jswatch": score_jswatch,
    "apilens": score_apilens,
    "cloudlens": score_cloudlens,
    "dnsforge": score_dnsforge,
}


def score_source_record(tool: str, record: dict[str, Any]) -> list[ScoreReason]:
    scorer = TOOL_SCORERS.get(tool)
    if scorer is None:
        return []
    return scorer(record)
