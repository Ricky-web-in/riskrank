"""Tests for per-tool scoring rules."""

from __future__ import annotations

from riskrank.models import REASON_REQUIRED_FIELDS
from riskrank.rules import (
    score_apilens,
    score_cloudlens,
    score_dnsforge,
    score_headerhawk,
    score_jswatch,
    score_sitefiles,
    score_urlsmith,
    score_webprobe,
    score_wellscan,
)


def _total(reasons: list) -> int:
    return sum(r.points for r in reasons)


def _assert_spec_reasons(reasons: list, tool: str) -> None:
    assert reasons
    for reason in reasons:
        dumped = reason.model_dump()
        assert set(dumped.keys()) == REASON_REQUIRED_FIELDS
        assert reason.signal
        assert reason.source_tool == tool
        assert isinstance(reason.evidence, str)


def test_webprobe_scoring() -> None:
    reasons = score_webprobe(
        {
            "tool": "webprobe",
            "url": "https://admin.example.com",
            "status_code": 403,
            "title": "Admin",
            "server": "nginx",
            "redirect_chain": ["a", "b", "c", "d"],
            "error": "",
        },
    )
    assert _total(reasons) > 0
    _assert_spec_reasons(reasons, "webprobe")


def test_urlsmith_scoring() -> None:
    reasons = score_urlsmith(
        {
            "tool": "urlsmith",
            "tags": ["admin", "login", "api"],
            "param_count": 5,
            "path": "/admin",
            "error": "",
        },
    )
    assert _total(reasons) >= 30
    _assert_spec_reasons(reasons, "urlsmith")
    admin = next(r for r in reasons if r.signal == "admin_path")
    assert admin.points == 20
    assert admin.evidence == "tag admin"


def test_headerhawk_scoring() -> None:
    reasons = score_headerhawk(
        {
            "findings": [{"id": "x", "severity": "critical", "title": "Missing HSTS", "check": "hsts"}],
            "error": "",
        },
    )
    assert any(r.points == 20 for r in reasons)
    _assert_spec_reasons(reasons, "headerhawk")


def test_sitefiles_scoring() -> None:
    reasons = score_sitefiles(
        {
            "file_type": "robots",
            "status_code": 200,
            "items": [{"path": "/admin"}],
            "metadata": {"sensitive_paths": True},
            "error": "",
        },
    )
    assert _total(reasons) >= 10
    _assert_spec_reasons(reasons, "sitefiles")


def test_wellscan_scoring() -> None:
    reasons = score_wellscan(
        {
            "endpoint": "/.well-known/openid-configuration",
            "metadata_type": "openid-configuration",
            "status_code": 200,
            "error": "",
        },
    )
    assert _total(reasons) >= 20
    _assert_spec_reasons(reasons, "wellscan")


def test_jswatch_scoring() -> None:
    reasons = score_jswatch(
        {"type": "secret", "severity": "high", "tags": ["api"], "error": ""},
    )
    assert _total(reasons) >= 40
    _assert_spec_reasons(reasons, "jswatch")


def test_apilens_scoring() -> None:
    reasons = score_apilens(
        {
            "api_type": "swagger",
            "paths": [{"path": f"/p{i}"} for i in range(12)],
            "findings": [{"severity": "high", "title": "Exposed"}],
            "error": "",
        },
    )
    assert _total(reasons) >= 25
    _assert_spec_reasons(reasons, "apilens")


def test_cloudlens_scoring() -> None:
    reasons = score_cloudlens(
        {
            "provider": "aws_s3",
            "confidence": 0.9,
            "signals": ["a", "b"],
            "http": {"body_indicators": ["public"]},
            "error": "",
        },
    )
    assert _total(reasons) >= 12
    _assert_spec_reasons(reasons, "cloudlens")


def test_dnsforge_scoring() -> None:
    reasons = score_dnsforge(
        {
            "hostname": "api.staging.example.com",
            "records": [{"type": "A"}, {"type": "TXT"}],
            "wildcard": True,
            "error": "",
        },
    )
    assert _total(reasons) >= 14
    _assert_spec_reasons(reasons, "dnsforge")


def test_reason_generation_has_signal() -> None:
    reasons = score_urlsmith({"tags": ["admin"], "error": ""})
    assert reasons[0].signal == "admin_path"
    assert reasons[0].points == 20
    assert reasons[0].evidence == "tag admin"
