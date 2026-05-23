"""Tests for aggregation, risk levels, and filters."""

from __future__ import annotations

from riskrank.loader import load_jsonl_file
from riskrank.models import ParsedSourceRecord, RiskRankRecord, ScoreReason
from riskrank.scoring import (
    calculate_risk_level,
    filter_by_min_score,
    filter_top_n,
    finalize_score,
    merge_reasons,
    score_parsed_records,
)


def test_calculate_risk_level() -> None:
    assert calculate_risk_level(85) == "critical"
    assert calculate_risk_level(72) == "high"
    assert calculate_risk_level(45) == "medium"
    assert calculate_risk_level(25) == "low"
    assert calculate_risk_level(5) == "info"


def test_finalize_score_cap() -> None:
    reasons, total = finalize_score(
        [ScoreReason(signal="a", points=60, source_tool="urlsmith", evidence="x")],
    )
    assert total == 60
    assert len(reasons) == 1


def test_merge_reasons_dedupes() -> None:
    a = ScoreReason(signal="tag_admin", points=5, source_tool="urlsmith", evidence="tag admin")
    merged = merge_reasons([[a], [a]])
    assert len(merged) == 1


def test_host_grouping(fixtures_dir) -> None:
    wp = load_jsonl_file(fixtures_dir / "webprobe.jsonl").records
    us = load_jsonl_file(fixtures_dir / "urlsmith.jsonl").records
    rows = score_parsed_records(wp + us, group_by="host")
    assert len(rows) == 1
    assert rows[0].host == "admin.example.com"
    assert rows[0].record_count == 2
    assert rows[0].reasons
    assert rows[0].score == sum(r.points for r in rows[0].reasons)


def test_asset_grouping_separate_paths() -> None:
    parsed = [
        ParsedSourceRecord(
            raw={"tool": "urlsmith", "url": "https://a.test/one", "tags": ["api"], "error": ""},
            tool="urlsmith",
            asset="https://a.test/one",
            host="a.test",
        ),
        ParsedSourceRecord(
            raw={"tool": "urlsmith", "url": "https://a.test/two", "tags": ["admin"], "error": ""},
            tool="urlsmith",
            asset="https://a.test/two",
            host="a.test",
        ),
    ]
    rows = score_parsed_records(parsed, group_by="asset")
    assert len(rows) == 2
    for row in rows:
        assert row.reasons
        assert row.score == sum(r.points for r in row.reasons)


def test_top_n_filtering() -> None:
    rows = [
        RiskRankRecord(
            asset="a",
            host="a",
            score=90,
            risk_level="critical",
            reasons=[ScoreReason(signal="x", points=90, source_tool="urlsmith", evidence="e")],
        ),
        RiskRankRecord(
            asset="b",
            host="b",
            score=50,
            risk_level="medium",
            reasons=[ScoreReason(signal="y", points=50, source_tool="urlsmith", evidence="e")],
        ),
    ]
    assert len(filter_top_n(rows, 1)) == 1
    assert filter_top_n(rows, 1)[0].asset == "a"


def test_min_score_filtering() -> None:
    rows = [
        RiskRankRecord(
            asset="a",
            host="a",
            score=90,
            risk_level="critical",
            reasons=[ScoreReason(signal="x", points=90, source_tool="urlsmith", evidence="e")],
        ),
        RiskRankRecord(
            asset="b",
            host="b",
            score=10,
            risk_level="info",
            reasons=[ScoreReason(signal="y", points=10, source_tool="urlsmith", evidence="e")],
        ),
    ]
    filtered = filter_by_min_score(rows, 20)
    assert len(filtered) == 1
    assert filtered[0].asset == "a"
