"""Pydantic models for riskrank input parsing and JSONL output."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

RiskLevel = Literal["critical", "high", "medium", "low", "info"]
GroupBy = Literal["asset", "host"]
OutputFormat = Literal["jsonl", "markdown"]

REASON_REQUIRED_FIELDS = frozenset({"signal", "points", "source_tool", "evidence"})

SUPPORTED_SOURCE_TOOLS = frozenset(
    {
        "webprobe",
        "urlsmith",
        "headerhawk",
        "sitefiles",
        "wellscan",
        "jswatch",
        "apilens",
        "cloudlens",
        "dnsforge",
    }
)


class ScoreReason(BaseModel):
    """One explainable score contribution (SPEC reason object)."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    signal: str = Field(min_length=1)
    points: int
    source_tool: str = Field(min_length=1)
    evidence: str = ""

    def to_json_dict(self) -> dict[str, Any]:
        return {
            "signal": self.signal,
            "points": self.points,
            "source_tool": self.source_tool,
            "evidence": self.evidence,
        }


class RiskRankRecord(BaseModel):
    """JSONL output row matching PROMPT/SPEC schema."""

    model_config = ConfigDict(extra="forbid")

    tool: Literal["riskrank"] = "riskrank"
    asset: str = ""
    host: str = ""
    score: int = 0
    risk_level: RiskLevel = "info"
    reasons: list[ScoreReason] = Field(default_factory=list)
    source_tools: list[str] = Field(default_factory=list)
    record_count: int = 0
    timestamp: str = ""
    error: str = ""

    def model_dump_jsonl(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "asset": self.asset,
            "host": self.host,
            "score": self.score,
            "risk_level": self.risk_level,
            "reasons": [r.to_json_dict() for r in self.reasons],
            "source_tools": list(self.source_tools),
            "record_count": self.record_count,
            "timestamp": self.timestamp,
            "error": self.error,
        }


class ParsedSourceRecord(BaseModel):
    """Normalized view of one input JSONL object."""

    raw: dict[str, Any] = Field(default_factory=dict)
    tool: str = ""
    asset: str = ""
    host: str = ""
    line_number: int = 0
    source_file: str = ""
