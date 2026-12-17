"""Tests for configuration loading."""

from __future__ import annotations

from pathlib import Path

import pytest

from diligence_snapshot.config import DealContext, ScanConfig, load_deal_context


def test_load_json_deal_context(tmp_path: Path):
    path = tmp_path / "deal.json"
    path.write_text(
        '{"client_name": "C", "target_name": "T", "deal_questions": ["Is it safe?"]}',
        encoding="utf-8",
    )
    deal = load_deal_context(path)
    assert deal.client_name == "C"
    assert deal.target_name == "T"
    assert deal.deal_questions[0]["question"] == "Is it safe?"


def test_load_toml_deal_context(tmp_path: Path):
    path = tmp_path / "deal.toml"
    path.write_text('client_name = "C"\ntarget_name = "T"\n', encoding="utf-8")
    deal = load_deal_context(path)
    assert deal.target_name == "T"


def test_invalid_env_rejected(tmp_path: Path):
    with pytest.raises(ValueError):
        ScanConfig(env="staging", repo_path=tmp_path, deal=DealContext()).validate()


def test_missing_config_file(tmp_path: Path):
    with pytest.raises(FileNotFoundError):
        load_deal_context(tmp_path / "nope.json")
