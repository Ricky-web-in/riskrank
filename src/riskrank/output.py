"""JSONL and Markdown output formatting."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from riskrank.models import RiskRankRecord
from riskrank.validate import validate_record


def record_to_jsonl_line(record: RiskRankRecord) -> str:
    validate_record(record)
    return json.dumps(record.model_dump_jsonl(), ensure_ascii=False) + "\n"


def records_to_jsonl(records: list[RiskRankRecord]) -> str:
    return "".join(record_to_jsonl_line(r) for r in records)


def records_to_markdown(records: list[RiskRankRecord]) -> str:
    lines: list[str] = ["# riskrank report", ""]
    if not records:
        lines.append("_No assets matched the filters._")
        lines.append("")
        return "\n".join(lines)

    lines.append("| Rank | Asset | Host | Score | Risk | Sources | Records |")
    lines.append("| --- | --- | --- | ---: | --- | --- | ---: |")
    for index, row in enumerate(records, start=1):
        sources = ", ".join(row.source_tools) if row.source_tools else "—"
        lines.append(
            f"| {index} | `{row.asset}` | `{row.host}` | {row.score} | **{row.risk_level}** | {sources} | {row.record_count} |",
        )
    lines.append("")

    for row in records:
        lines.append(f"## {row.asset} — {row.score} ({row.risk_level})")
        lines.append("")
        if row.error:
            lines.append(f"- **Error:** {row.error}")
        lines.append(f"- **Host:** `{row.host}`")
        lines.append(f"- **Source tools:** {', '.join(row.source_tools) or '—'}")
        lines.append(f"- **Input records:** {row.record_count}")
        lines.append(f"- **Timestamp:** {row.timestamp}")
        lines.append("")
        lines.append("### Reasons")
        lines.append("")
        if not row.reasons:
            lines.append("_No scoring reasons._")
        else:
            for reason in row.reasons:
                sign = "+" if reason.points >= 0 else ""
                lines.append(
                    f"- **{sign}{reason.points}** `{reason.signal}` ({reason.source_tool}): {reason.evidence}",
                )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def write_output(content: str, output_path: str | None) -> None:
    if output_path:
        Path(output_path).write_text(content, encoding="utf-8")
    else:
        sys.stdout.write(content)
