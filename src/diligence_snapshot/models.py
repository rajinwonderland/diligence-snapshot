"""Shared report models for diligence findings and scorecards."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Rating(str, Enum):
    RED = "Red"
    YELLOW = "Yellow"
    GREEN = "Green"
    NOT_ASSESSED = "Not assessed"


class Severity(str, Enum):
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


@dataclass(slots=True)
class Finding:
    """A single diligence finding with evidence, impact, and recommendation."""

    area: str
    title: str
    evidence: str
    impact: str
    recommendation: str
    severity: Severity = Severity.MEDIUM
    rating_hint: Rating = Rating.YELLOW
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["rating_hint"] = self.rating_hint.value
        return data


@dataclass(slots=True)
class ScorecardEntry:
    area: str
    rating: Rating
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "area": self.area,
            "rating": self.rating.value,
            "summary": self.summary,
        }


@dataclass(slots=True)
class DealQuestionAnswer:
    question: str
    answer: str
    basis: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class DealRisk:
    risk: str
    severity: Severity
    deal_term: str
    cost_estimate: str

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass(slots=True)
class RemediationStep:
    days: str
    action: str
    owner: str
    done_when: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class MethodNote:
    category: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class DiligenceReport:
    """Full first-pass diligence report matching the sample report structure."""

    target_name: str
    client_name: str
    transaction: str
    reviewer: str
    date: str
    recommendation: str
    holdback_estimate: str
    target_profile: str
    product: str
    engagement: str
    top_findings: list[str]
    deal_questions: list[DealQuestionAnswer]
    scorecard: list[ScorecardEntry]
    findings: list[Finding]
    risks: list[DealRisk]
    remediation_plan: list[RemediationStep]
    methods: list[MethodNote]
    limitations: list[str]
    scanned_path: str
    deal_context_supplied: bool = False
    scanners_run: list[str] = field(default_factory=list)
    scanner_notes: list[str] = field(default_factory=list)

    def rating_counts(self) -> dict[str, int]:
        counts = {
            Rating.RED.value: 0,
            Rating.YELLOW.value: 0,
            Rating.GREEN.value: 0,
            Rating.NOT_ASSESSED.value: 0,
        }
        for entry in self.scorecard:
            counts[entry.rating.value] = counts.get(entry.rating.value, 0) + 1
        return counts

    def assessed_rating_counts(self) -> dict[str, int]:
        """Red/Yellow/Green only. Not assessed areas are excluded from scoring."""
        counts = self.rating_counts()
        return {
            Rating.RED.value: counts.get(Rating.RED.value, 0),
            Rating.YELLOW.value: counts.get(Rating.YELLOW.value, 0),
            Rating.GREEN.value: counts.get(Rating.GREEN.value, 0),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_name": self.target_name,
            "client_name": self.client_name,
            "transaction": self.transaction,
            "reviewer": self.reviewer,
            "date": self.date,
            "recommendation": self.recommendation,
            "holdback_estimate": self.holdback_estimate,
            "target_profile": self.target_profile,
            "product": self.product,
            "engagement": self.engagement,
            "deal_context_supplied": self.deal_context_supplied,
            "top_findings": list(self.top_findings),
            "deal_questions": [q.to_dict() for q in self.deal_questions],
            "scorecard": [s.to_dict() for s in self.scorecard],
            "findings": [f.to_dict() for f in self.findings],
            "risks": [r.to_dict() for r in self.risks],
            "remediation_plan": [s.to_dict() for s in self.remediation_plan],
            "methods": [m.to_dict() for m in self.methods],
            "limitations": list(self.limitations),
            "scanned_path": self.scanned_path,
            "scanners_run": list(self.scanners_run),
            "scanner_notes": list(self.scanner_notes),
            "rating_counts": self.rating_counts(),
            "assessed_rating_counts": self.assessed_rating_counts(),
        }
