"""Secrets must never appear in cleartext in report output."""

from __future__ import annotations

from pathlib import Path

from diligence_snapshot.config import DealContext
from diligence_snapshot.diligence import build_report
from diligence_snapshot.renderers import render_json, render_markdown
from diligence_snapshot.scanners.secrets import SecretsScanner
from diligence_snapshot.util import display_repo_path, redact


def test_redact_masks_password_and_secret_key_assignments():
    assert "***REDACTED***" in redact('password: hunter2hunter2')
    assert "hunter2hunter2" not in redact('password: hunter2hunter2')
    masked = redact('SECRET_KEY = "abcdefghijklmnopqrstuvwxyz012345"')
    assert "***REDACTED***" in masked
    assert "abcdefghijklmnopqrstuvwxyz012345" not in masked


def test_redact_masks_prefixed_secret_names():
    masked = redact("DB_PASSWORD=superdbpassvalue")
    assert "DB_PASSWORD=***REDACTED***" == masked or "***REDACTED***" in masked
    assert "superdbpassvalue" not in masked
    masked_mysql = redact('MYSQL_SECRET_KEY: "mysqlsecretvalue12"')
    assert "mysqlsecretvalue12" not in masked_mysql
    assert "***REDACTED***" in masked_mysql


def test_password_assignment_is_detected(tmp_path: Path, scan_config_factory):
    repo = tmp_path / "leak"
    repo.mkdir()
    (repo / "config.yml").write_text("password: hunter2hunter2\n", encoding="utf-8")
    result = SecretsScanner().scan(scan_config_factory(repo))
    assert result.metrics["working_tree_hits"] >= 1
    blob = " ".join(f.evidence for f in result.findings)
    assert "hunter2hunter2" not in blob
    assert "***REDACTED***" in blob


def test_prefixed_password_assignment_is_detected_and_redacted(
    tmp_path: Path, scan_config_factory
):
    repo = tmp_path / "leak-prefixed"
    repo.mkdir()
    (repo / "config.env").write_text("DB_PASSWORD=superdbpassvalue\n", encoding="utf-8")
    result = SecretsScanner().scan(scan_config_factory(repo))
    assert result.metrics["working_tree_hits"] >= 1
    blob = " ".join(f.evidence for f in result.findings)
    assert "superdbpassvalue" not in blob
    assert "***REDACTED***" in blob


def test_reports_never_echo_secret_values(risky_repo: Path, scan_config_factory):
    config = scan_config_factory(
        risky_repo,
        deal=DealContext(
            client_name="Test Client",
            target_name="Fixture Target",
            supplied=True,
        ),
    )
    from diligence_snapshot.scanners import (
        CIHealthScanner,
        DependencyScanner,
        InfrastructureScanner,
        SecretsScanner,
    )

    results = [
        DependencyScanner().scan(config),
        SecretsScanner().scan(config),
        CIHealthScanner().scan(config),
        InfrastructureScanner().scan(config),
    ]
    report = build_report(config, results)
    markdown = render_markdown(report)
    payload = render_json(report)
    for clear in (
        "abcdefghijklmnopqrstuvwxyz012345",
        "hunter2hunter2",
        "supersecretvalue123456",
        "AKIATESTKEYNOTREAL01",
        "AKIATESTKEYNOTREAL02",
    ):
        # Constructed at runtime in fixtures. Ensure neither report form contains them.
        assert clear not in markdown
        assert clear not in payload


def test_display_repo_path_is_relative(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    target = tmp_path / "repo"
    target.mkdir()
    assert display_repo_path(target) == "repo"
    assert "/Users/" not in display_repo_path(target)
