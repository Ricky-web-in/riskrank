"""Validate riskrank JSONL output against the SPEC reason schema."""

from __future__ import annotations

from typing import Any

from riskrank.migrate import is_legacy_reason
from riskrank.models import REASON_REQUIRED_FIELDS, RiskRankRecord, ScoreReason


def reason_to_dict(reason: ScoreReason) -> dict[str, Any]:
    """Serialize one reason with exactly the four SPEC fields."""
    return reason.to_json_dict()


def validate_reason_dict(reason: dict[str, Any]) -> None:
    """Raise ValueError if a reason object is not SPEC-compliant."""
    if is_legacy_reason(reason):
        raise ValueError(
            "legacy reason format detected (missing 'signal'); "
            "regenerate with: uv run riskrank -i <inputs> -o <file> "
            "or repair with: uv run riskrank repair -i <file> -o <file>",
        )

    keys = set(reason.keys())
    if keys != REASON_REQUIRED_FIELDS:
        extra = keys - REASON_REQUIRED_FIELDS
        missing = REASON_REQUIRED_FIELDS - keys
        msg_parts = []
        if missing:
            msg_parts.append(f"missing {sorted(missing)}")
        if extra:
            msg_parts.append(f"unexpected {sorted(extra)}")
        raise ValueError(f"invalid reason keys: {', '.join(msg_parts)}; got {sorted(keys)}")

    signal = reason["signal"]
    if not isinstance(signal, str) or not signal:
        raise ValueError("reason.signal must be a non-empty string")

    points = reason["points"]
    if not isinstance(points, int) or isinstance(points, bool):
        raise ValueError("reason.points must be an integer")

    source_tool = reason["source_tool"]
    if not isinstance(source_tool, str) or not source_tool:
        raise ValueError("reason.source_tool must be a non-empty string")

    if not isinstance(reason["evidence"], str):
        raise ValueError("reason.evidence must be a string")


def validate_record(record: RiskRankRecord) -> None:
    """Raise ValueError if a riskrank row is not valid for emission."""
    if not record.reasons:
        raise ValueError(f"scored asset {record.asset!r} has empty reasons")
    if record.score <= 0:
        raise ValueError(f"scored asset {record.asset!r} must have positive score")

    total = 0
    for reason in record.reasons:
        validate_reason_dict(reason.to_json_dict())
        total += reason.points

    if record.score != total:
        raise ValueError(
            f"asset {record.asset!r}: score {record.score} != sum(reason.points) {total}",
        )


def validate_output_line(data: dict[str, Any]) -> None:
    """Validate one parsed JSONL output object."""
    if data.get("tool") != "riskrank":
        raise ValueError("output tool must be riskrank")
    reasons = data.get("reasons")
    if not isinstance(reasons, list) or not reasons:
        raise ValueError("reasons must be a non-empty list")
    for reason in reasons:
        if not isinstance(reason, dict):
            raise ValueError("each reason must be an object")
        validate_reason_dict(reason)
    score = data.get("score")
    if not isinstance(score, int) or isinstance(score, bool):
        raise ValueError("score must be an integer")
    if score != sum(int(r["points"]) for r in reasons):
        raise ValueError("score must equal sum of reason points")
