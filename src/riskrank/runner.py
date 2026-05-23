"""Orchestrate loading, scoring, filtering, and output."""

from __future__ import annotations

import sys
from dataclasses import dataclass

from riskrank.loader import LoadResult, load_inputs
from riskrank.models import GroupBy, OutputFormat, RiskRankRecord
from riskrank.output import records_to_jsonl, records_to_markdown, write_output
from riskrank.scoring import filter_by_min_score, filter_top_n, score_parsed_records


@dataclass
class RunConfig:
    input_files: list[str]
    input_dirs: list[str]
    stdin_text: str | None
    output_path: str | None
    output_format: OutputFormat
    min_score: int | None
    top: int | None
    group_by: GroupBy
    verbose: bool


@dataclass
class RunResult:
    records: list[RiskRankRecord]
    load_result: LoadResult


def run_riskrank(config: RunConfig) -> RunResult:
    loaded = load_inputs(
        input_files=config.input_files,
        input_dirs=config.input_dirs,
        stdin_text=config.stdin_text,
    )

    if config.verbose and loaded.parse_errors:
        for err in loaded.parse_errors:
            print(f"riskrank: warning: {err}", file=sys.stderr)
        if loaded.skipped_lines:
            print(f"riskrank: skipped {loaded.skipped_lines} invalid line(s)", file=sys.stderr)

    scored = score_parsed_records(loaded.records, group_by=config.group_by)
    scored = filter_by_min_score(scored, config.min_score)
    scored = filter_top_n(scored, config.top)

    if config.output_format == "jsonl":
        content = records_to_jsonl(scored)
    else:
        content = records_to_markdown(scored)

    write_output(content, config.output_path)

    if config.verbose:
        print(
            f"riskrank: input_rows={len(loaded.records)} output_rows={len(scored)}",
            file=sys.stderr,
        )

    return RunResult(records=scored, load_result=loaded)
