"""Markdown renderer for diligence snapshot reports."""

from __future__ import annotations

from diligence_snapshot.models import DiligenceReport, Rating
from diligence_snapshot.util import redact


def render_markdown(report: DiligenceReport) -> str:
    assessed = report.assessed_rating_counts()
    counts = report.rating_counts()
    lines: list[str] = []

    lines.append(f"# Technical diligence snapshot: {report.target_name}")
    lines.append("")
    lines.append(f"{report.date} · {report.reviewer}")
    lines.append("")
    lines.append(
        "This is a first-pass automated diligence snapshot. It follows the structure "
        "of a technical diligence engagement report. Figures and conclusions outside "
        "the scanned evidence should be confirmed with interviews and the data room."
    )
    lines.append("")
    lines.append("## Engagement summary")
    lines.append("")
    lines.append(f"**Recommendation:** {report.recommendation}")
    lines.append("")
    lines.append("| Item | Detail |")
    lines.append("| --- | --- |")
    lines.append(f"| Client | {report.client_name} |")
    lines.append(f"| Target | {report.target_name} |")
    lines.append(f"| Transaction | {report.transaction} |")
    lines.append(f"| Target profile | {report.target_profile} |")
    lines.append(f"| Product | {report.product} |")
    lines.append(f"| Engagement | {report.engagement} |")
    lines.append(f"| Scanned path | `{report.scanned_path}` |")
    lines.append(
        f"| Deal context | "
        f"{'Supplied' if report.deal_context_supplied else 'Not supplied (cost bands withheld)'} |"
    )
    lines.append("")
    lines.append("The findings that matter most from assessed areas:")
    lines.append("")
    for idx, item in enumerate(report.top_findings, start=1):
        lines.append(f"{idx}. {item}")
    lines.append("")

    lines.append("## Deal questions")
    lines.append("")
    lines.append(
        "Questions below are answered from the automated scan. Each answer is supported "
        "in the findings section."
    )
    lines.append("")
    lines.append("| Question | Answer | Basis |")
    lines.append("| --- | --- | --- |")
    for q in report.deal_questions:
        lines.append(
            f"| {_cell(q.question)} | {_cell(q.answer)} | {_cell(q.basis)} |"
        )
    lines.append("")

    lines.append("## Scorecard")
    lines.append("")
    lines.append(
        f"Assessed areas: {assessed.get(Rating.RED.value, 0)} red, "
        f"{assessed.get(Rating.YELLOW.value, 0)} yellow, "
        f"{assessed.get(Rating.GREEN.value, 0)} green. "
        f"{counts.get(Rating.NOT_ASSESSED.value, 0)} areas are Not assessed and are "
        "excluded from the score and any cost bands. Green means no action needed from "
        "this scan. Yellow means fix within 100 days. Red means resolve before closing."
    )
    lines.append("")
    lines.append("| Area | Rating | Summary |")
    lines.append("| --- | --- | --- |")
    for entry in report.scorecard:
        lines.append(
            f"| {_cell(entry.area)} | {entry.rating.value} | {_cell(entry.summary)} |"
        )
    lines.append("")

    lines.append("## Findings by area")
    lines.append("")
    lines.append(
        "Each finding gives the evidence, the business impact, and the recommendation. "
        "Areas are ordered by severity among assessed findings."
    )
    lines.append("")

    current_area = None
    for finding in report.findings:
        if finding.area != current_area:
            current_area = finding.area
            lines.append(f"### {current_area}")
            lines.append("")
        lines.append(f"**{finding.title}** ({finding.severity.value})")
        lines.append("")
        lines.append(f"- **Evidence.** {finding.evidence}")
        lines.append(f"- **Impact.** {finding.impact}")
        lines.append(f"- **Recommendation.** {finding.recommendation}")
        lines.append("")

    lines.append("## Risks tied to deal terms")
    lines.append("")
    if report.deal_context_supplied:
        lines.append(
            f"Remediation holdback suggested by this pass: **{report.holdback_estimate}**. "
            "One or more risks may gate closing. The rest belong in price, escrow, or "
            "post-closing covenants. Not assessed areas are omitted from this table."
        )
    else:
        lines.append(
            "Deal context was not supplied, so remediation dollar figures are withheld. "
            "Risks below are directional only. Not assessed areas are omitted."
        )
    lines.append("")
    lines.append("| Risk | Severity | Recommended deal term | Cost estimate |")
    lines.append("| --- | --- | --- | --- |")
    for risk in report.risks:
        lines.append(
            f"| {_cell(risk.risk)} | {risk.severity.value} | "
            f"{_cell(risk.deal_term)} | {_cell(risk.cost_estimate)} |"
        )
    if not report.risks:
        lines.append("| None from assessed scan findings | — | — | — |")
    lines.append("")

    lines.append("## 100-day remediation plan")
    lines.append("")
    lines.append(
        "The plan clears yellow items within 100 days of closing, with red and "
        "security fixes first. Not assessed areas appear only as follow-up interview work."
    )
    lines.append("")
    lines.append("| Days | Action | Owner | Done when |")
    lines.append("| --- | --- | --- | --- |")
    for step in report.remediation_plan:
        lines.append(
            f"| {_cell(step.days)} | {_cell(step.action)} | "
            f"{_cell(step.owner)} | {_cell(step.done_when)} |"
        )
    lines.append("")

    lines.append("## Scope, method, and limitations")
    lines.append("")
    lines.append(
        "The review covered technology signals available from repository and optional "
        "cloud access. It did not cover financial, legal, or commercial diligence beyond "
        "where they touch the technology."
    )
    lines.append("")
    lines.append("Method:")
    lines.append("")
    for method in report.methods:
        lines.append(f"- **{method.category}:** {method.detail}")
    lines.append("")
    lines.append("Limitations:")
    lines.append("")
    for limitation in report.limitations:
        lines.append(f"- {limitation}")
    lines.append("")
    if report.scanner_notes:
        lines.append("Scanner notes:")
        lines.append("")
        for note in report.scanner_notes:
            lines.append(f"- {note}")
        lines.append("")

    return redact("\n".join(lines).rstrip() + "\n")


def _cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ").strip()
