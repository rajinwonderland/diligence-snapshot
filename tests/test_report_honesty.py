"""Guards against overclaiming in diligence reports."""

from __future__ import annotations

from pathlib import Path

from diligence_snapshot.config import DealContext
from diligence_snapshot.diligence import build_report
from diligence_snapshot.models import Rating
from diligence_snapshot.renderers import render_markdown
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


def test_title_is_not_sample_report(clean_repo: Path, scan_config_factory):
    report = build_report(scan_config_factory(clean_repo), _run_all(scan_config_factory(clean_repo)))
    markdown = render_markdown(report)
    assert markdown.startswith("# Technical diligence snapshot:")
    assert "Sample technical due diligence report" not in markdown


def test_default_reviewer_is_automated_scan(clean_repo: Path, scan_config_factory):
    config = scan_config_factory(clean_repo, deal=DealContext())
    report = build_report(config, _run_all(config))
    assert report.reviewer == "Automated scan"


def test_unscanned_areas_are_not_assessed_and_excluded_from_cost(
    clean_repo: Path, scan_config_factory
):
    config = scan_config_factory(clean_repo, deal=DealContext())
    report = build_report(config, _run_all(config))
    not_assessed = [
        s for s in report.scorecard if s.rating == Rating.NOT_ASSESSED
    ]
    assert {s.area for s in not_assessed} >= {
        "Data pipelines and provenance",
        "Models and reproducibility",
        "API product and billing",
    }
    assert all(s.rating == Rating.NOT_ASSESSED for s in not_assessed)
    # Without deal context, no invented dollar holdback.
    assert "$" not in report.holdback_estimate
    assert "Not estimated" in report.holdback_estimate
    assert all("$" not in r.cost_estimate for r in report.risks)


def test_deal_context_enables_cost_bands(risky_repo: Path, scan_config_factory):
    deal = DealContext(
        client_name="Test Client",
        target_name="Fixture Target",
        transaction="Test diligence",
        reviewer="Reviewer Example",
        supplied=True,
    )
    config = scan_config_factory(risky_repo, deal=deal)
    report = build_report(config, _run_all(config))
    assert report.deal_context_supplied is True
    assert report.reviewer == "Reviewer Example"
    assert "$" in report.holdback_estimate
    # Not assessed areas must not be Yellow placeholders that inflate scorecards.
    assert all(
        s.rating == Rating.NOT_ASSESSED
        for s in report.scorecard
        if s.area
        in {
            "Data pipelines and provenance",
            "Models and reproducibility",
            "API product and billing",
        }
    )
