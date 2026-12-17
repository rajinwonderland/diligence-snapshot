"""CLI integration tests."""

from __future__ import annotations

import json
from pathlib import Path

from diligence_snapshot.cli import main


def test_cli_writes_reports_for_risky_repo(risky_repo: Path, tmp_path: Path):
    out = tmp_path / "reports"
    code = main(
        [
            str(risky_repo),
            "--env",
            "test",
            "--skip-aws",
            "--skip-gh",
            "--format",
            "both",
            "--output-dir",
            str(out),
            "--strict",
        ]
    )
    assert code == 2
    md = out / "diligence-report.md"
    js = out / "diligence-report.json"
    assert md.is_file()
    assert js.is_file()
    text = md.read_text(encoding="utf-8")
    assert "Engagement summary" in text
    assert "Scorecard" in text
    payload = json.loads(js.read_text(encoding="utf-8"))
    assert payload["rating_counts"]["Red"] >= 1


def test_cli_with_deal_config(clean_repo: Path, tmp_path: Path):
    config_path = tmp_path / "deal.json"
    config_path.write_text(
        json.dumps(
            {
                "client_name": "Acme Ventures",
                "target_name": "Widget Co",
                "transaction": "Seed extension",
                "reviewer": "Raj",
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "out"
    code = main(
        [
            str(clean_repo),
            "--env",
            "test",
            "--config",
            str(config_path),
            "--skip-aws",
            "--skip-gh",
            "--output-dir",
            str(out),
        ]
    )
    assert code == 0
    text = (out / "diligence-report.md").read_text(encoding="utf-8")
    assert "Widget Co" in text
    assert "Acme Ventures" in text


def test_cli_bad_path_returns_one(tmp_path: Path):
    code = main([str(tmp_path / "missing-repo"), "--env", "test"])
    assert code == 1
