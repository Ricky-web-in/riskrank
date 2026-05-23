"""Tests for JSONL and Markdown output."""

from __future__ import annotations

import json

from riskrank.models import REASON_REQUIRED_FIELDS, RiskRankRecord, ScoreReason
from riskrank.output import record_to_jsonl_line, records_to_markdown


def test_jsonl_output_schema() -> None:
    record = RiskRankRecord(
        asset="https://admin.example.com",
        host="admin.example.com",
        score=20,
        risk_level="low",
        reasons=[
            ScoreReason(
                signal="admin_path",
                points=20,
                source_tool="urlsmith",
                evidence="tag admin",
            ),
        ],
        source_tools=["webprobe", "urlsmith"],
        record_count=4,
        timestamp="2026-01-01T12:00:00Z",
        error="",
    )
    data = json.loads(record_to_jsonl_line(record))
    assert data["tool"] == "riskrank"
    assert data["asset"] == "https://admin.example.com"
    assert data["host"] == "admin.example.com"
    assert data["score"] == 20
    assert data["risk_level"] == "low"
    reason = data["reasons"][0]
    assert reason["signal"] == "admin_path"
    assert reason["points"] == 20
    assert reason["source_tool"] == "urlsmith"
    assert reason["evidence"] == "tag admin"
    assert data["source_tools"] == ["webprobe", "urlsmith"]
    assert data["record_count"] == 4
    assert data["timestamp"] == "2026-01-01T12:00:00Z"
    assert data["error"] == ""
    reason_obj = data["reasons"][0]
    assert set(reason_obj.keys()) == REASON_REQUIRED_FIELDS
    assert data["score"] == sum(r["points"] for r in data["reasons"])


def test_markdown_output() -> None:
    record = RiskRankRecord(
        asset="https://a.test",
        host="a.test",
        score=10,
        risk_level="info",
        reasons=[
            ScoreReason(
                signal="admin_tag",
                points=10,
                source_tool="urlsmith",
                evidence="tag admin",
            ),
        ],
        source_tools=["urlsmith"],
        record_count=1,
        timestamp="2026-01-01T12:00:00Z",
    )
    md = records_to_markdown([record])
    assert "# riskrank report" in md
    assert "https://a.test" in md
    assert "admin_tag" in md
    assert "+10" in md
