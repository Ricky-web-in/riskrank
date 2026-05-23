"""Tests for JSONL loading."""

from __future__ import annotations

from io import StringIO

from riskrank.loader import load_jsonl_directory, load_jsonl_file, load_jsonl_stream, parse_jsonl_line


def test_parse_jsonl_line_valid() -> None:
    raw, err = parse_jsonl_line('{"tool":"urlsmith","url":"https://a.test"}', line_number=1)
    assert err is None
    assert raw is not None
    assert raw["tool"] == "urlsmith"


def test_parse_jsonl_line_invalid() -> None:
    raw, err = parse_jsonl_line("{bad", line_number=2, source_file="x.jsonl")
    assert raw is None
    assert err is not None
    assert "x.jsonl:2" in err


def test_load_jsonl_file(fixtures_dir) -> None:
    result = load_jsonl_file(fixtures_dir / "urlsmith.jsonl")
    assert len(result.records) == 1
    assert result.records[0].tool == "urlsmith"


def test_load_jsonl_directory(fixtures_dir) -> None:
    result = load_jsonl_directory(fixtures_dir)
    assert len(result.records) >= 8


def test_load_jsonl_stream_skips_blank() -> None:
    data = '\n{"tool":"urlsmith","url":"https://a.test"}\n'
    result = load_jsonl_stream(StringIO(data))
    assert len(result.records) == 1


def test_invalid_jsonl_handling(fixtures_dir) -> None:
    result = load_jsonl_file(fixtures_dir / "invalid.jsonl")
    assert result.skipped_lines == 1
    assert len(result.parse_errors) == 1
    assert len(result.records) == 1
