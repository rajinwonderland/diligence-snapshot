"""JSON renderer for machine-readable diligence reports."""

from __future__ import annotations

import json
from typing import Any

from diligence_snapshot.models import DiligenceReport
from diligence_snapshot.util import redact


def render_json(report: DiligenceReport) -> str:
    return json.dumps(_redact_tree(report.to_dict()), indent=2, sort_keys=False) + "\n"


def _redact_tree(value: Any) -> Any:
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, list):
        return [_redact_tree(item) for item in value]
    if isinstance(value, dict):
        return {key: _redact_tree(item) for key, item in value.items()}
    return value
