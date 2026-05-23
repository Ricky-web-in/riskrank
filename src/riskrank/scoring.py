"""Aggregate source records, apply rules, and build prioritized risk rows."""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime

from riskrank.models import GroupBy, ParsedSourceRecord, RiskLevel, RiskRankRecord, ScoreReason
from riskrank.normalization import asset_for_grouping, extract_asset_identity
from riskrank.rules import score_source_record

RISK_LEVEL_THRESHOLDS: list[tuple[int, RiskLevel]] = [
    (80, "critical"),
    (60, "high"),
    (40, "medium"),
    (20, "low"),
    (0, "info"),
]

SCORE_MAXIMUM = 100


def utc_timestamp() -> str:
    return datetime.now(UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def calculate_risk_level(score: int) -> RiskLevel:
    for threshold, level in RISK_LEVEL_THRESHOLDS:
        if score >= threshold:
            return level
    return "info"


def merge_reasons(reason_lists: list[list[ScoreReason]]) -> list[ScoreReason]:
    merged: list[ScoreReason] = []
    seen: set[tuple[str, str, int, str]] = set()
    for reasons in reason_lists:
        for reason in reasons:
            key = (reason.signal, reason.evidence, reason.points, reason.source_tool)
            if key in seen:
                continue
            seen.add(key)
            merged.append(reason)
    merged.sort(key=lambda r: (-r.points, r.signal, r.evidence))
    return merged


def finalize_score(reasons: list[ScoreReason]) -> tuple[list[ScoreReason], int]:
    """
    Return reasons and total score.

    Score equals the sum of reason points. When the raw total exceeds SCORE_MAXIMUM,
    append a negative score_cap reason so the sum matches the capped score.
    """
    result = list(reasons)
    raw_total = sum(r.points for r in result)
    if raw_total > SCORE_MAXIMUM:
        result.append(
            ScoreReason(
                signal="score_cap",
                points=SCORE_MAXIMUM - raw_total,
                source_tool="riskrank",
                evidence=f"aggregated score capped at {SCORE_MAXIMUM}",
            ),
        )
        raw_total = SCORE_MAXIMUM
    return result, max(0, raw_total)


def score_parsed_records(
    parsed: list[ParsedSourceRecord],
    *,
    group_by: GroupBy = "asset",
    timestamp: str | None = None,
) -> list[RiskRankRecord]:
    """Group input rows, score each group, return unsorted risk rows."""
    ts = timestamp or utc_timestamp()
    buckets: dict[str, dict[str, object]] = defaultdict(
        lambda: {"records": [], "reasons": [], "tools": set(), "asset": "", "host": ""},
    )

    for row in parsed:
        raw = row.raw
        tool = row.tool or str(raw.get("tool", "")).lower()
        asset, host = extract_asset_identity(raw)
        if not asset and not host:
            asset, host = row.asset, row.host
        group_asset, group_host = asset_for_grouping(asset, host, group_by)
        if not group_asset:
            continue

        bucket = buckets[group_asset]
        bucket["asset"] = group_asset
        bucket["host"] = group_host or host or group_asset
        recs = bucket["records"]
        assert isinstance(recs, list)
        recs.append(row)

        tools = bucket["tools"]
        assert isinstance(tools, set)
        if tool:
            tools.add(tool)

        reasons = score_source_record(tool, raw)
        reason_list = bucket["reasons"]
        assert isinstance(reason_list, list)
        reason_list.append(reasons)

    output: list[RiskRankRecord] = []
    for bucket in buckets.values():
        recs = bucket["records"]
        assert isinstance(recs, list)
        reason_lists = bucket["reasons"]
        assert isinstance(reason_lists, list)
        tools = bucket["tools"]
        assert isinstance(tools, set)

        merged = merge_reasons(reason_lists)
        if not merged:
            continue

        final_reasons, total = finalize_score(merged)
        output.append(
            RiskRankRecord(
                asset=str(bucket["asset"]),
                host=str(bucket["host"]),
                score=total,
                risk_level=calculate_risk_level(total),
                reasons=final_reasons,
                source_tools=sorted(tools),
                record_count=len(recs),
                timestamp=ts,
                error="",
            ),
        )

    output.sort(key=lambda r: (-r.score, r.asset))
    return output


def filter_by_min_score(records: list[RiskRankRecord], min_score: int | None) -> list[RiskRankRecord]:
    if min_score is None:
        return records
    return [r for r in records if r.score >= min_score]


def filter_top_n(records: list[RiskRankRecord], top: int | None) -> list[RiskRankRecord]:
    if top is None or top <= 0:
        return records
    return records[:top]
