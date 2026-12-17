"""Tests for CI and process scanning."""

from __future__ import annotations

from pathlib import Path

from diligence_snapshot.models import Rating
from diligence_snapshot.scanners.ci_health import CIHealthScanner


def test_clean_repo_ci_signals(clean_repo: Path, scan_config_factory):
    result = CIHealthScanner().scan(scan_config_factory(clean_repo))
    assert result.metrics["has_tests"] is True
    assert result.metrics["has_codeowners"] is True
    assert result.metrics["dependency_updates"] is True
    assert result.metrics["ci_files"]
    assert not any(f.rating_hint == Rating.RED for f in result.findings)


def test_risky_repo_missing_ci_and_bus_factor(risky_repo: Path, scan_config_factory):
    result = CIHealthScanner().scan(scan_config_factory(risky_repo))
    titles = " ".join(f.title.lower() for f in result.findings)
    assert "no ci" in titles
    assert "test" in titles
    assert result.metrics.get("top_author_share", 0) >= 0.7
    assert any("key-person" in f.title.lower() for f in result.findings)
