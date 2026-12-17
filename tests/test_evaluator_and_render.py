"""Tests for report assembly and renderers."""

from __future__ import annotations

import json
from pathlib import Path

from diligence_snapshot.diligence import build_report
from diligence_snapshot.models import Rating
from diligence_snapshot.renderers import render_json, render_markdown
from diligence_snapshot.scanners import (
    CIHealthScanner,
    DependencyScanner,
    InfrastructureScanner,
    SecretsScanner,
)


def _run_all(config):
    return [
        DependencyScanner().scan(config),
        SecretsScanner().scan(config),
        CIHealthScanner().scan(config),
        InfrastructureScanner().scan(config),
    ]


def test_report_matches_sample_sections(risky_repo: Path, scan_config_factory):
    config = scan_config_factory(risky_repo)
    report = build_report(config, _run_all(config))

    assert report.target_name == "Fixture Target"
    assert report.top_findings
    assert report.deal_questions
    assert report.scorecard
    assert any(s.rating == Rating.RED for s in report.scorecard)
    assert report.findings
    assert report.risks
    assert report.remediation_plan
    assert report.methods
    assert report.limitations
    assert report.holdback_estimate
    assert "Not estimated" in report.holdback_estimate

    markdown = render_markdown(report)
    for heading in (
        "# Technical diligence snapshot:",
        "## Engagement summary",
        "## Deal questions",
        "## Scorecard",
        "## Findings by area",
        "## Risks tied to deal terms",
        "## 100-day remediation plan",
        "## Scope, method, and limitations",
    ):
        assert heading in markdown
    assert "Sample technical due diligence report" not in markdown
    assert any(s.rating == Rating.NOT_ASSESSED for s in report.scorecard)

    payload = json.loads(render_json(report))
    assert payload["target_name"] == "Fixture Target"
    assert "rating_counts" in payload
    assert payload["scorecard"]


def test_clean_repo_recommendation_not_red_gated(clean_repo: Path, scan_config_factory):
    config = scan_config_factory(clean_repo)
    report = build_report(config, _run_all(config))
    assert "conditional on resolving red items" not in report.recommendation
    security = next((s for s in report.scorecard if s.area == "Security and compliance"), None)
    assert security is not None
    assert security.rating != Rating.RED
    assert all(
        s.rating != Rating.RED
        for s in report.scorecard
        if s.rating != Rating.NOT_ASSESSED
    )
