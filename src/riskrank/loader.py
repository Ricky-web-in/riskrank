"""Load JSONL records from files, directories, and stdin."""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TextIO

from riskrank.models import ParsedSourceRecord
from riskrank.normalization import extract_asset_identity, infer_tool_name


@dataclass
class LoadResult:
    records: list[ParsedSourceRecord] = field(default_factory=list)
    skipped_lines: int = 0
    parse_errors: list[str] = field(default_factory=list)


def parse_jsonl_line(
    line: str,
    *,
    line_number: int,
    source_file: str = "",
) -> tuple[dict[str, Any] | None, str | None]:
    """Parse one JSONL line; return (object, error_message)."""
    stripped = line.strip()
    if not stripped:
        return None, None
    if stripped.startswith("#"):
        return None, None
    try:
        data = json.loads(stripped)
    except json.JSONDecodeError as exc:
        return None, f"{source_file}:{line_number}: {exc.msg}"
    if not isinstance(data, dict):
        return None, f"{source_file}:{line_number}: expected JSON object"
    return data, None


def _wrap_raw(
    raw: dict[str, Any],
    *,
    line_number: int,
    source_file: str,
) -> ParsedSourceRecord:
    tool = infer_tool_name(raw)
    asset, host = extract_asset_identity(raw)
    return ParsedSourceRecord(
        raw=raw,
        tool=tool,
        asset=asset,
        host=host,
        line_number=line_number,
        source_file=source_file,
    )


def load_jsonl_stream(
    stream: TextIO,
    *,
    source_file: str = "",
) -> LoadResult:
    result = LoadResult()
    for line_number, line in enumerate(stream, start=1):
        raw, err = parse_jsonl_line(line, line_number=line_number, source_file=source_file)
        if err:
            result.skipped_lines += 1
            result.parse_errors.append(err)
            continue
        if raw is None:
            continue
        if str(raw.get("tool", "")).strip().lower() == "riskrank":
            continue
        result.records.append(
            _wrap_raw(raw, line_number=line_number, source_file=source_file),
        )
    return result


def load_jsonl_file(path: str | Path) -> LoadResult:
    file_path = Path(path)
    with file_path.open(encoding="utf-8") as handle:
        loaded = load_jsonl_stream(handle, source_file=str(file_path))
    return loaded


def load_jsonl_directory(directory: str | Path) -> LoadResult:
    dir_path = Path(directory)
    if not dir_path.is_dir():
        msg = f"not a directory: {dir_path}"
        return LoadResult(parse_errors=[msg])

    combined = LoadResult()
    jsonl_files = sorted(
        p
        for p in dir_path.glob("*.jsonl")
        if p.name not in {"out.jsonl", "sample-out.jsonl"} and "-out" not in p.stem
    )
    if not jsonl_files:
        combined.parse_errors.append(f"no .jsonl files in {dir_path}")
        return combined

    for file_path in jsonl_files:
        part = load_jsonl_file(file_path)
        combined.records.extend(part.records)
        combined.skipped_lines += part.skipped_lines
        combined.parse_errors.extend(part.parse_errors)
    return combined


def read_stdin_if_available() -> str | None:
    if sys.stdin.isatty():
        return None
    data = sys.stdin.read()
    if not data.strip():
        return None
    return data


def load_inputs(
    *,
    input_files: list[str],
    input_dirs: list[str],
    stdin_text: str | None,
) -> LoadResult:
    combined = LoadResult()
    for path in input_files:
        part = load_jsonl_file(path)
        combined.records.extend(part.records)
        combined.skipped_lines += part.skipped_lines
        combined.parse_errors.extend(part.parse_errors)

    for directory in input_dirs:
        part = load_jsonl_directory(directory)
        combined.records.extend(part.records)
        combined.skipped_lines += part.skipped_lines
        combined.parse_errors.extend(part.parse_errors)

    if stdin_text:
        from io import StringIO

        part = load_jsonl_stream(StringIO(stdin_text), source_file="<stdin>")
        combined.records.extend(part.records)
        combined.skipped_lines += part.skipped_lines
        combined.parse_errors.extend(part.parse_errors)

    return combined
