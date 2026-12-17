"""Shared fixtures for diligence-snapshot tests."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from diligence_snapshot.config import DealContext, ScanConfig


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )


@pytest.fixture
def scan_config_factory(tmp_path: Path):
    def _factory(repo: Path, **overrides) -> ScanConfig:
        values = {
            "env": "test",
            "repo_path": repo,
            "output_dir": tmp_path / "out",
            "output_format": "both",
            "skip_aws": True,
            "skip_gh": True,
            "max_commits": 100,
            "strict": False,
            "deal": DealContext(
                client_name="Test Client",
                target_name="Fixture Target",
                transaction="Test diligence",
                reviewer="Automated scan",
                supplied=False,
            ),
        }
        values.update(overrides)
        config = ScanConfig(**values)
        config.validate()
        return config

    return _factory


@pytest.fixture
def clean_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "clean-repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test User")

    (repo / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    (repo / ".gitignore").write_text(
        ".env\n.env.*\n*.pem\nid_rsa\ncredentials.json\n",
        encoding="utf-8",
    )
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "clean"\nversion = "0.1.0"\nrequires-python = ">=3.11"\n'
        'dependencies = ["requests==2.32.0"]\n',
        encoding="utf-8",
    )
    (repo / "requirements.txt").write_text("requests==2.32.0\n", encoding="utf-8")
    workflows = repo / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "ci.yml").write_text(
        "name: ci\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - uses: actions/checkout@v4\n      - run: pytest\n",
        encoding="utf-8",
    )
    (repo / ".github" / "dependabot.yml").write_text(
        "version: 2\nupdates:\n  - package-ecosystem: pip\n    directory: /\n    schedule:\n      interval: weekly\n",
        encoding="utf-8",
    )
    (repo / ".github" / "CODEOWNERS").write_text("* @team\n", encoding="utf-8")
    tests = repo / "tests"
    tests.mkdir()
    (tests / "test_smoke.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    (repo / "main.py").write_text("print('hello')\n", encoding="utf-8")

    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial clean commit")
    return repo


@pytest.fixture
def risky_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "risky-repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.email", "owner@example.com")
    _git(repo, "config", "user.name", "Dominant Owner")

    # Build fixture secrets at runtime so this test module does not itself
    # contain live-looking credential strings for self-scans of the tool repo.
    aws_key_tree = "AKIA" + "TESTKEYNOTREAL01"
    aws_key_history = "AKIA" + "TESTKEYNOTREAL02"
    app_secret = "abcdefghijklmnopqrstuvwxyz012345"

    (repo / "package.json").write_text(
        '{\n  "name": "risky",\n  "version": "1.0.0",\n  "license": "AGPL-3.0",\n'
        '  "dependencies": {\n    "leftpad": "*"\n  }\n}\n',
        encoding="utf-8",
    )
    (repo / "requirements.txt").write_text("flask\nrequests>=2.0\n", encoding="utf-8")
    (repo / ".env").write_text(
        "API_KEY=supersecretvalue123456\n"
        f"AWS_ACCESS_KEY_ID={aws_key_tree}\n",
        encoding="utf-8",
    )
    (repo / "infra" / "main.tf").parent.mkdir(parents=True)
    (repo / "infra" / "main.tf").write_text(
        'provider "aws" {\n  region = "us-east-1"\n}\n\n'
        'resource "aws_security_group_rule" "open" {\n'
        '  type = "ingress"\n'
        '  cidr_blocks = ["0.0.0.0/0"]\n'
        "}\n\n"
        'resource "aws_db_instance" "db" {\n'
        "  publicly_accessible = true\n"
        "  storage_encrypted = false\n"
        '  instance_type = "db.t3.medium"\n'
        "}\n",
        encoding="utf-8",
    )
    (repo / "Dockerfile").write_text(
        "FROM python:latest\nCOPY . /app\nCMD [\"python\", \"app.py\"]\n",
        encoding="utf-8",
    )
    (repo / "app.py").write_text(
        f'SECRET_KEY = "{app_secret}"\nprint(SECRET_KEY)\n',
        encoding="utf-8",
    )

    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "add risky baseline")

    # Historical secret in an old commit, then remove from tree tip for history-only hit
    leaked = repo / "old_secret.txt"
    leaked.write_text(
        f"aws_key={aws_key_history}\n",
        encoding="utf-8",
    )
    _git(repo, "add", "old_secret.txt")
    _git(repo, "commit", "-m", "accidentally add key")
    leaked.unlink()
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "remove key from tree")

    # Keep commit authorship concentrated
    for i in range(8):
        f = repo / f"note_{i}.txt"
        f.write_text(f"note {i}\n", encoding="utf-8")
        _git(repo, "add", str(f.name))
        _git(repo, "commit", "-m", f"note {i}")

    return repo
