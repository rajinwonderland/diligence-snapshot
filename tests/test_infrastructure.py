"""Tests for infrastructure scanning."""

from __future__ import annotations

from pathlib import Path

from diligence_snapshot.models import Rating
from diligence_snapshot.scanners.infrastructure import InfrastructureScanner


def test_clean_repo_without_iac(clean_repo: Path, scan_config_factory):
    result = InfrastructureScanner().scan(scan_config_factory(clean_repo))
    assert result.metrics["iac_file_count"] == 0
    assert any("no infrastructure-as-code" in f.title.lower() for f in result.findings)


def test_risky_repo_flags_open_ingress_and_containers(risky_repo: Path, scan_config_factory):
    result = InfrastructureScanner().scan(scan_config_factory(risky_repo))
    assert result.metrics["iac_file_count"] >= 1
    titles = " ".join(f.title.lower() for f in result.findings)
    assert "0.0.0.0/0" in titles or "ingress" in titles
    assert "encrypt" in titles
    assert "root" in titles or "latest" in titles
    assert any(f.rating_hint == Rating.RED for f in result.findings)
    assert any("single-region" in f.title.lower() for f in result.findings)
