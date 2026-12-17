"""Configuration for diligence-snapshot across environments."""

from __future__ import annotations

import json
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


SUPPORTED_ENVS = ("dev", "test", "prod")


@dataclass(slots=True)
class DealContext:
    """Optional deal context used to fill the engagement summary."""

    client_name: str = "Client (not specified)"
    target_name: str = "Target repository"
    transaction: str = "Technical diligence snapshot"
    target_profile: str = "Profile not provided. Report is based on repository and cloud scan only."
    product: str = "Product description not provided."
    engagement: str = "Automated first-pass scan of repository and optional cloud account."
    reviewer: str = "Automated scan"
    deal_questions: list[dict[str, str]] = field(default_factory=list)
    # True only when loaded from an explicit --config file.
    supplied: bool = False

    @classmethod
    def from_mapping(cls, data: dict[str, Any], *, supplied: bool = True) -> DealContext:
        questions = data.get("deal_questions") or []
        normalized: list[dict[str, str]] = []
        for item in questions:
            if isinstance(item, str):
                normalized.append({"question": item})
            elif isinstance(item, dict) and item.get("question"):
                normalized.append(
                    {
                        "question": str(item["question"]),
                        "answer": str(item.get("answer", "")),
                        "basis": str(item.get("basis", "")),
                    }
                )
        return cls(
            client_name=str(data.get("client_name", cls.client_name)),
            target_name=str(data.get("target_name", cls.target_name)),
            transaction=str(data.get("transaction", cls.transaction)),
            target_profile=str(data.get("target_profile", cls.target_profile)),
            product=str(data.get("product", cls.product)),
            engagement=str(data.get("engagement", cls.engagement)),
            reviewer=str(data.get("reviewer", cls.reviewer)),
            deal_questions=normalized,
            supplied=supplied,
        )


@dataclass(slots=True)
class ScanConfig:
    """Runtime scan configuration."""

    env: str = "dev"
    repo_path: Path = field(default_factory=lambda: Path("."))
    output_dir: Path = field(default_factory=lambda: Path("diligence-out"))
    output_format: str = "markdown"
    aws_profile: str | None = None
    aws_region: str | None = None
    skip_aws: bool = False
    skip_gh: bool = False
    max_commits: int = 500
    strict: bool = False
    deal: DealContext = field(default_factory=DealContext)

    def validate(self) -> None:
        if self.env not in SUPPORTED_ENVS:
            raise ValueError(
                f"Unsupported env '{self.env}'. Use one of: {', '.join(SUPPORTED_ENVS)}"
            )
        if self.output_format not in {"markdown", "json", "both"}:
            raise ValueError("output_format must be markdown, json, or both")
        if self.max_commits < 1:
            raise ValueError("max_commits must be >= 1")
        if not self.repo_path.exists():
            raise FileNotFoundError(f"Repository path does not exist: {self.repo_path}")


def load_deal_context(path: Path | None) -> DealContext:
    """Load optional deal context from JSON or TOML."""
    if path is None:
        return DealContext()
    if not path.exists():
        raise FileNotFoundError(f"Config file not found: {path}")

    text = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()
    if suffix == ".json":
        data = json.loads(text)
    elif suffix in {".toml", ".tml"}:
        data = tomllib.loads(text)
    else:
        raise ValueError("Config file must be .json or .toml")

    if not isinstance(data, dict):
        raise ValueError("Config root must be an object/table")
    return DealContext.from_mapping(data, supplied=True)
