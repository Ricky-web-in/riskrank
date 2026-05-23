"""CLI integration tests."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from riskrank.cli import app

runner = CliRunner()
ROOT = Path(__file__).resolve().parent.parent


def test_help() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "riskrank" in result.stdout


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "riskrank" in result.stdout


def test_cli_defaults_require_input() -> None:
    result = runner.invoke(app, [])
    assert result.exit_code != 0


def test_input_file_jsonl(fixtures_dir) -> None:
    path = fixtures_dir / "urlsmith.jsonl"
    result = runner.invoke(app, ["-i", str(path)])
    assert result.exit_code == 0
    row = json.loads(result.stdout.strip().splitlines()[0])
    assert row["tool"] == "riskrank"


def test_repeated_input(fixtures_dir) -> None:
    a = fixtures_dir / "webprobe.jsonl"
    b = fixtures_dir / "urlsmith.jsonl"
    result = runner.invoke(app, ["-i", str(a), "-i", str(b), "--group-by", "host"])
    assert result.exit_code == 0
    lines = [json.loads(line) for line in result.stdout.strip().splitlines()]
    assert len(lines) == 1
    assert set(lines[0]["source_tools"]) == {"webprobe", "urlsmith"}


def test_directory_input(fixtures_dir) -> None:
    result = runner.invoke(app, ["-d", str(fixtures_dir), "--top", "3"])
    assert result.exit_code == 0
    assert len(result.stdout.strip().splitlines()) <= 3


def test_stdin_input() -> None:
    payload = '{"tool":"urlsmith","url":"https://stdin.test/x","host":"stdin.test","path":"/x","tags":["api"],"param_count":0,"error":""}\n'
    result = runner.invoke(app, [], input=payload)
    assert result.exit_code == 0
    row = json.loads(result.stdout.strip())
    assert row["host"] == "stdin.test"


def test_format_markdown(fixtures_dir) -> None:
    result = runner.invoke(app, ["-i", str(fixtures_dir / "urlsmith.jsonl"), "--format", "markdown"])
    assert result.exit_code == 0
    assert "# riskrank report" in result.stdout


def test_output_file(tmp_path, fixtures_dir) -> None:
    out = tmp_path / "out.jsonl"
    result = runner.invoke(
        app,
        ["-i", str(fixtures_dir / "urlsmith.jsonl"), "-o", str(out)],
    )
    assert result.exit_code == 0
    assert out.read_text(encoding="utf-8").startswith("{")


def test_min_score_and_top(fixtures_dir) -> None:
    result = runner.invoke(
        app,
        ["-d", str(fixtures_dir), "--min-score", "50", "--top", "2"],
    )
    assert result.exit_code == 0
    rows = [json.loads(line) for line in result.stdout.strip().splitlines() if line]
    assert len(rows) <= 2
    assert all(r["score"] >= 50 for r in rows)


def test_group_by_host(fixtures_dir) -> None:
    result = runner.invoke(
        app,
        ["-i", str(fixtures_dir / "webprobe.jsonl"), "--group-by", "host"],
    )
    assert result.exit_code == 0
    row = json.loads(result.stdout.strip())
    assert row["asset"] == "admin.example.com"
