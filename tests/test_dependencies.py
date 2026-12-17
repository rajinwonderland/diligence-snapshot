"""Tests for dependency and license scanning."""

from __future__ import annotations

from pathlib import Path

from diligence_snapshot.models import Rating
from diligence_snapshot.scanners.dependencies import DependencyScanner


def test_clean_repo_has_green_or_mild_dependency_findings(clean_repo: Path, scan_config_factory):
    config = scan_config_factory(clean_repo)
    result = DependencyScanner().scan(config)
    assert result.name == "dependencies"
    assert result.metrics["manifest_count"] >= 1
    assert result.metrics["has_root_license"] is True
    assert any(f.rating_hint == Rating.GREEN for f in result.findings) or all(
        f.rating_hint != Rating.RED for f in result.findings
    )


def test_risky_repo_flags_agpl_and_unpinned(risky_repo: Path, scan_config_factory):
    config = scan_config_factory(risky_repo)
    result = DependencyScanner().scan(config)
    titles = " ".join(f.title.lower() for f in result.findings)
    assert "restrictive" in titles or "license" in titles
    assert any(f.rating_hint == Rating.RED for f in result.findings)
    assert any("unpin" in f.title.lower() for f in result.findings)
    assert any("lockfile" in f.title.lower() for f in result.findings)


def test_no_manifests(tmp_path: Path, scan_config_factory):
    repo = tmp_path / "empty"
    repo.mkdir()
    (repo / "README.md").write_text("empty\n", encoding="utf-8")
    result = DependencyScanner().scan(scan_config_factory(repo))
    assert any("no dependency manifests" in f.title.lower() for f in result.findings)
