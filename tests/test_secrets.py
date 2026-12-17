"""Tests for secret scanning."""

from __future__ import annotations

from pathlib import Path

from diligence_snapshot.models import Rating
from diligence_snapshot.scanners.secrets import SecretsScanner
from diligence_snapshot.util import redact


def test_clean_repo_secrets_green(clean_repo: Path, scan_config_factory):
    result = SecretsScanner().scan(scan_config_factory(clean_repo))
    assert any(f.rating_hint == Rating.GREEN for f in result.findings)
    assert result.metrics["working_tree_hits"] == 0
    assert result.metrics["history_hits"] == 0


def test_risky_repo_detects_working_tree_and_history(risky_repo: Path, scan_config_factory):
    result = SecretsScanner().scan(scan_config_factory(risky_repo))
    assert result.metrics["working_tree_hits"] >= 1
    assert result.metrics["history_hits"] >= 1
    assert result.metrics["tracked_env_files"] >= 1
    assert any(f.rating_hint == Rating.RED for f in result.findings)
    blob = " ".join(f.evidence for f in result.findings)
    assert "AKIA" + "TESTKEYNOTREAL01" not in blob
    assert "AKIA" + "TESTKEYNOTREAL02" not in blob


def test_redact_masks_aws_keys():
    assert "AKIA****************" in redact("key=" + "AKIA" + "TESTKEYNOTREAL01")


def test_aws_documentation_example_keys_are_allowlisted(
    tmp_path: Path, scan_config_factory
):
    repo = tmp_path / "examples-only"
    repo.mkdir()
    example_a = "AKIA" + "IOSFODNN7EXAMPLE"
    example_b = "AKIA" + "I44QH8DHBEXAMPLE"
    (repo / "notes.txt").write_text(
        f"demo={example_a}\nother={example_b}\n",
        encoding="utf-8",
    )
    result = SecretsScanner().scan(scan_config_factory(repo))
    assert result.metrics["working_tree_hits"] == 0

