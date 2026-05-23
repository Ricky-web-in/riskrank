"""End-to-end validation: zero schema errors on all fixture outputs."""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from riskrank.cli import app
from riskrank.loader import load_jsonl_directory
from riskrank.migrate import migrate_legacy_reason
from riskrank.runner import RunConfig, run_riskrank
from riskrank.scoring import score_parsed_records
from riskrank.validate import validate_output_line, validate_reason_dict

runner = CliRunner()


def _assert_line(line: str) -> None:
    data = json.loads(line)
    validate_output_line(data)
    for reason in data["reasons"]:
        _ = reason["signal"]
        _ = reason["points"]
        _ = reason["source_tool"]
        _ = reason["evidence"]


def test_validate_rejects_legacy_reason_keys() -> None:
    with pytest.raises(ValueError, match="legacy reason format"):
        validate_reason_dict(
            {"points": 1, "reason": "old", "source_tool": "urlsmith", "rule": "x"},
        )


def test_migrate_legacy_reason() -> None:
    migrated = migrate_legacy_reason(
        {"points": 20, "reason": "urlsmith tag 'admin'", "source_tool": "urlsmith", "rule": "urlsmith:tag:admin"},
    )
    assert migrated["signal"] == "admin_path"
    assert migrated["evidence"] == "urlsmith tag 'admin'"
    assert migrated["points"] == 20


def test_all_fixtures_validate(fixtures_dir) -> None:
    loaded = load_jsonl_directory(fixtures_dir)
    rows = score_parsed_records(loaded.records)
    assert rows
    for row in rows:
        validate_output_line(row.model_dump_jsonl())


def test_cli_stdout_zero_errors(fixtures_dir, tmp_path) -> None:
    out = tmp_path / "out.jsonl"
    run_riskrank(
        RunConfig(
            input_files=[],
            input_dirs=[str(fixtures_dir)],
            stdin_text=None,
            output_path=str(out),
            output_format="jsonl",
            min_score=None,
            top=None,
            group_by="asset",
            verbose=False,
        ),
    )
    for line in out.read_text(encoding="utf-8").splitlines():
        if line.strip():
            _assert_line(line)


def test_sample_recon_validates(fixtures_dir, tmp_path) -> None:
    out = tmp_path / "sample-out.jsonl"
    run_riskrank(
        RunConfig(
            input_files=[str(fixtures_dir / "sample-recon.jsonl")],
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
    lines = [ln for ln in out.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert lines
    for line in lines:
        _assert_line(line)


def test_validate_command(tmp_path, fixtures_dir) -> None:
    out = tmp_path / "rank.jsonl"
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
    result = runner.invoke(app, ["validate", str(out)])
    assert result.exit_code == 0, result.stdout
    assert "scoring output looks valid" in result.stdout


def test_repair_command_legacy(tmp_path) -> None:
    legacy = {
        "tool": "riskrank",
        "asset": "https://admin.example.com",
        "host": "admin.example.com",
        "score": 15,
        "risk_level": "info",
        "reasons": [
            {"points": 20, "reason": "tag admin", "source_tool": "urlsmith", "rule": "urlsmith:tag:admin"},
        ],
        "source_tools": ["urlsmith"],
        "record_count": 1,
        "timestamp": "2026-01-01T12:00:00Z",
        "error": "",
    }
    src = tmp_path / "legacy.jsonl"
    dst = tmp_path / "fixed.jsonl"
    src.write_text(json.dumps(legacy) + "\n", encoding="utf-8")

    result = runner.invoke(app, ["repair", str(src), "-o", str(dst)])
    assert result.exit_code == 0, result.stderr

    fixed = json.loads(dst.read_text(encoding="utf-8").strip())
    assert fixed["reasons"][0]["signal"] == "admin_path"
    assert fixed["score"] == 20
    _assert_line(dst.read_text(encoding="utf-8").strip())
