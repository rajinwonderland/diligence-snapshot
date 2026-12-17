"""Report renderers."""

from diligence_snapshot.renderers.json_renderer import render_json
from diligence_snapshot.renderers.markdown import render_markdown

__all__ = ["render_markdown", "render_json"]
