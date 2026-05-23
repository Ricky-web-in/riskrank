"""Tests for asset identity and host grouping helpers."""

from __future__ import annotations

from riskrank.normalization import (
    asset_for_grouping,
    extract_asset_identity,
    host_from_url,
    infer_tool_name,
    normalize_asset_url,
)


def test_extract_asset_identity_url() -> None:
    record = {"tool": "urlsmith", "url": "https://admin.example.com/login?x=1"}
    asset, host = extract_asset_identity(record)
    assert host == "admin.example.com"
    assert asset == "https://admin.example.com/login"


def test_extract_asset_identity_dnsforge() -> None:
    record = {"hostname": "api.example.com", "records": []}
    asset, host = extract_asset_identity(record)
    assert asset == "api.example.com"
    assert host == "api.example.com"
    assert infer_tool_name(record) == "dnsforge"


def test_normalize_asset_url_strips_query() -> None:
    assert normalize_asset_url("https://ExAMPLE.com/path/?q=1#frag") == "https://example.com/path"


def test_host_from_url() -> None:
    assert host_from_url("https://admin.example.com:8443/x") == "admin.example.com"


def test_asset_for_grouping_host_mode() -> None:
    asset, host = asset_for_grouping("https://a.test/a", "a.test", "host")
    assert asset == "a.test"
    assert host == "a.test"
