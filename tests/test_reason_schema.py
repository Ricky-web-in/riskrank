"""Tests for SPEC-compliant reason objects in output."""

from __future__ import annotations

import json
from typing import Any

import pytest

from riskrank.loader import load_jsonl_directory, load_jsonl_file
from riskrank.models import REASON_REQUIRED_FIELDS, RiskRankRecord, ScoreReason
from riskrank.output import record_to_jsonl_line
from riskrank.runner import RunConfig, run_riskrank
from riskrank.scoring import finalize_score, score_parsed_records


def assert_reason_shape(reason: dict[str, Any]) -> None:
    assert set(reason.keys()) == REASON_REQUIRED_FIELDS
    assert isinstance(reason["signal"], str) and reason["signal"]
    assert isinstance(reason["points"], int)
    assert isinstance(reason["source_tool"], str) and reason["source_tool"]
    assert isinstance(reason["evidence"], str)


def assert_record_reasons(record: dict[str, Any]) -> None:
    reasons = record["reasons"]
    assert isinstance(reasons, list)
    assert reasons, "scored assets must have non-empty reasons"
    for reason in reasons:
        assert_reason_shape(reason)
    assert record["score"] == sum(r["points"] for r in reasons)


def test_score_reason_model_fields() -> None:
    reason = ScoreReason(
        signal="admin_path",
        points=20,
        source_tool="urlsmith",
        evidence="tag admin",
    )
    dumped = reason.model_dump()
    assert set(dumped.keys()) == REASON_REQUIRED_FIELDS


def test_every_output_reason_has_required_fields(fixtures_dir) -> None:
    loaded = load_jsonl_file(fixtures_dir / "urlsmith.jsonl")
    rows = score_parsed_records(loaded.records)
    assert rows
    for row in rows:
        assert_record_reasons(row.model_dump_jsonl())


def test_points_is_integer() -> None:
    reason = ScoreReason(signal="x", points=5, source_tool="urlsmith", evidence="y")
    assert isinstance(reason.points, int)


def test_signal_and_source_tool_non_empty() -> None:
    with pytest.raises(ValueError):
        ScoreReason(signal="", points=1, source_tool="urlsmith", evidence="x")
    with pytest.raises(ValueError):
        ScoreReason(signal="x", points=1, source_tool="", evidence="x")


def test_evidence_is_string() -> None:
    reason = ScoreReason(signal="admin_tag", points=1, source_tool="urlsmith", evidence="tag admin")
    assert isinstance(reason.evidence, str)


def test_score_equals_sum_of_reason_points(fixtures_dir) -> None:
    loaded = load_jsonl_directory(fixtures_dir)
    for row in score_parsed_records(loaded.records):
        assert row.score == sum(r.points for r in row.reasons)


def test_score_cap_penalty_negative_points() -> None:
    many = [
        ScoreReason(signal=f"s{i}", points=30, source_tool="urlsmith", evidence="x")
        for i in range(5)
    ]
    reasons, total = finalize_score(many)
    assert total == 100
    cap = next(r for r in reasons if r.signal == "score_cap")
    assert cap.points < 0
    assert cap.source_tool == "riskrank"
    assert sum(r.points for r in reasons) == 100


def test_jsonl_schema_reason_keys() -> None:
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
        source_tools=["urlsmith"],
        record_count=1,
        timestamp="2026-01-01T12:00:00Z",
    )
    data = json.loads(record_to_jsonl_line(record))
    assert_record_reasons(data)
    reason = data["reasons"][0]
    assert reason["signal"] == "admin_path"
    assert reason["evidence"] == "tag admin"
    assert "reason" not in reason
    assert "rule" not in reason


def test_cli_output_reason_schema(fixtures_dir, tmp_path) -> None:
    out = tmp_path / "out.jsonl"
    run_riskrank(
        RunConfig(
            input_files=[str(fixtures_dir / "urlsmith.jsonl")],
            input_dirs=[],
            stdin_text=None,
            output_path=str(out),
            output_format="jsonl",
            min_score=None,
            top=None,
            group_by="asset",
            verbose=False,
        ),
    )
    for line in out.read_text(encoding="utf-8").strip().splitlines():
        assert_record_reasons(json.loads(line))
