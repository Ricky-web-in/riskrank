"""Migrate legacy riskrank JSONL reason objects to the current SPEC schema."""

from __future__ import annotations

import re
from typing import Any

from riskrank.models import REASON_REQUIRED_FIELDS

_LEGACY_REASON_KEY = "reason"
_LEGACY_RULE_KEY = "rule"


def is_legacy_reason(reason: dict[str, Any]) -> bool:
    return "signal" not in reason and (
        _LEGACY_REASON_KEY in reason or _LEGACY_RULE_KEY in reason
    )


def is_spec_reason(reason: dict[str, Any]) -> bool:
    return set(reason.keys()) == REASON_REQUIRED_FIELDS and bool(reason.get("signal"))


def migrate_legacy_reason(reason: dict[str, Any]) -> dict[str, Any]:
    """Convert pre-SPEC reason objects to signal/points/source_tool/evidence."""
    if is_spec_reason(reason):
        return {key: reason[key] for key in REASON_REQUIRED_FIELDS}

    rule = str(reason.get(_LEGACY_RULE_KEY, "")).strip()
    text = str(reason.get(_LEGACY_REASON_KEY, reason.get("evidence", ""))).strip()

    signal = "unknown_signal"
    if rule:
        if rule.startswith("urlsmith:tag:"):
            tag = rule.rsplit(":", 1)[-1]
            signal = "admin_path" if tag == "admin" else f"tag_{tag}"
        else:
            signal = re.sub(r"[^a-zA-Z0-9]+", "_", rule).strip("_").lower()
    elif text:
        signal = re.sub(r"[^a-zA-Z0-9]+", "_", text[:48]).strip("_").lower() or "unknown_signal"

    return {
        "signal": signal,
        "points": int(reason["points"]),
        "source_tool": str(reason["source_tool"]),
        "evidence": text,
    }


def migrate_output_line(data: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of one riskrank output row with migrated reasons and fixed score."""
    if data.get("tool") != "riskrank":
        msg = "only riskrank output rows can be migrated"
        raise ValueError(msg)

    reasons = data.get("reasons")
    if not isinstance(reasons, list):
        msg = "reasons must be a list"
        raise ValueError(msg)

    migrated = [migrate_legacy_reason(r) for r in reasons if isinstance(r, dict)]
    if not migrated:
        msg = "no reasons to migrate"
        raise ValueError(msg)

    score = sum(int(r["points"]) for r in migrated)
    updated = dict(data)
    updated["reasons"] = migrated
    updated["score"] = score
    return updated
