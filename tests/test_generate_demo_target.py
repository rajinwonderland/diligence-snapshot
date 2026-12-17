"""Tests for the demo-target generator script."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path


def _load_generator():
    script = Path(__file__).resolve().parents[1] / "scripts" / "generate_demo_target.py"
    spec = importlib.util.spec_from_file_location("generate_demo_target", script)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["generate_demo_target"] = module
    spec.loader.exec_module(module)
    return module


def test_generate_demo_target(tmp_path: Path):
    module = _load_generator()
    dest = tmp_path / "demo-target"
    module.generate(dest)
    assert (dest / "package.json").is_file()
    assert (dest / ".env").is_file()
    assert (dest / "infra" / "main.tf").is_file()
    assert (dest / ".git").is_dir()
