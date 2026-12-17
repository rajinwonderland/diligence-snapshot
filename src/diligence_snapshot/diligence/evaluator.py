"""Turn scanner findings into a diligence report."""

from __future__ import annotations

from collections import defaultdict
from datetime import date

from diligence_snapshot.config import DealContext, ScanConfig
from diligence_snapshot.models import (
    DealQuestionAnswer,
    DealRisk,
    DiligenceReport,
    Finding,
    MethodNote,
    Rating,
    RemediationStep,
    ScorecardEntry,
    Severity,
)
from diligence_snapshot.scanners.base import ScanResult
from diligence_snapshot.util import display_repo_path, redact

# Areas this tool can rate from repo/cloud signals.
ASSESSED_AREAS = [
    "Dependencies and licenses",
    "Security and compliance",
    "Infrastructure and cost",
    "Team and process",
    "Architecture and scalability",
]

# Areas that need interviews or a data room. Never invent Yellow or dollar impact.
NOT_ASSESSED_AREAS = [
    "Data pipelines and provenance",
    "Models and reproducibility",
    "API product and billing",
]

SCORECARD_AREAS = ASSESSED_AREAS + NOT_ASSESSED_AREAS

AREA_ALIASES = {
    "dependencies and licenses": "Dependencies and licenses",
    "security and compliance": "Security and compliance",
    "infrastructure and cost": "Infrastructure and cost",
    "team and process": "Team and process",
    "architecture and scalability": "Architecture and scalability",
    "data pipelines and provenance": "Data pipelines and provenance",
    "models and reproducibility": "Models and reproducibility",
    "api product and billing": "API product and billing",
    "data licensing and ip": "Dependencies and licenses",
}

HOLDBACK_UNAVAILABLE = (
    "Not estimated. Pass --config with deal context to enable remediation cost bands."
)


def build_report(config: ScanConfig, results: list[ScanResult]) -> DiligenceReport:
    findings = _merge_findings(results)
    scorecard = _build_scorecard(findings)
    include_costs = bool(config.deal.supplied)
    top = _top_findings(findings, scorecard)
    recommendation, holdback = _recommendation(scorecard, findings, include_costs)
    deal_questions = _deal_questions(config.deal, scorecard, findings, include_costs)
    risks = _deal_risks(findings, include_costs)
    plan = _remediation_plan(findings, scorecard)
    methods, limitations = _methods_and_limitations(config, results, include_costs)

    deal = config.deal
    target_name = deal.target_name
    if target_name == "Target repository":
        target_name = config.repo_path.resolve().name
    scanned_path = display_repo_path(config.repo_path)

    return DiligenceReport(
        target_name=target_name,
        client_name=deal.client_name,
        transaction=deal.transaction,
        reviewer=deal.reviewer or "Automated scan",
        date=date.today().isoformat(),
        recommendation=recommendation,
        holdback_estimate=holdback,
        target_profile=deal.target_profile,
        product=deal.product,
        engagement=deal.engagement,
        top_findings=[redact(item) for item in top],
        deal_questions=deal_questions,
        scorecard=scorecard,
        findings=_ordered_findings(findings, scorecard),
        risks=risks,
        remediation_plan=plan,
        methods=methods,
        limitations=limitations,
        scanned_path=scanned_path,
        deal_context_supplied=include_costs,
        scanners_run=[r.name for r in results],
        scanner_notes=[redact(note) for r in results for note in r.notes],
    )


def _normalize_area(area: str) -> str:
    return AREA_ALIASES.get(area.strip().lower(), area.strip())


def _merge_findings(results: list[ScanResult]) -> list[Finding]:
    merged: list[Finding] = []
    for result in results:
        for finding in result.findings:
            merged.append(
                Finding(
                    area=_normalize_area(finding.area),
                    title=redact(finding.title),
                    evidence=redact(finding.evidence),
                    impact=redact(finding.impact),
                    recommendation=redact(finding.recommendation),
                    severity=finding.severity,
                    rating_hint=finding.rating_hint,
                    tags=list(finding.tags),
                )
            )
    return merged


def _rating_rank(rating: Rating) -> int:
    return {
        Rating.RED: 0,
        Rating.YELLOW: 1,
        Rating.GREEN: 2,
        Rating.NOT_ASSESSED: 3,
    }[rating]


def _severity_rank(severity: Severity) -> int:
    return {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2}[severity]


def _is_assessed(entry: ScorecardEntry) -> bool:
    return entry.rating != Rating.NOT_ASSESSED


def _build_scorecard(findings: list[Finding]) -> list[ScorecardEntry]:
    by_area: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        by_area[finding.area].append(finding)

    scorecard: list[ScorecardEntry] = []
    for area in SCORECARD_AREAS:
        if area in NOT_ASSESSED_AREAS:
            scorecard.append(
                ScorecardEntry(
                    area=area,
                    rating=Rating.NOT_ASSESSED,
                    summary=(
                        "Not assessed by this automated scan. Needs interviews "
                        "and data-room review."
                    ),
                )
            )
            continue

        area_findings = by_area.get(area, [])
        if not area_findings:
            # No signal in an assessable area stays out of the scorecard.
            continue

        worst = min(area_findings, key=lambda f: _rating_rank(f.rating_hint))
        summary_source = worst
        non_green = [f for f in area_findings if f.rating_hint != Rating.GREEN]
        if non_green:
            summary_source = min(
                non_green,
                key=lambda f: (_rating_rank(f.rating_hint), _severity_rank(f.severity)),
            )
        scorecard.append(
            ScorecardEntry(
                area=area,
                rating=worst.rating_hint,
                summary=summary_source.title,
            )
        )

    return scorecard


def _ordered_findings(
    findings: list[Finding], scorecard: list[ScorecardEntry]
) -> list[Finding]:
    area_order = {entry.area: idx for idx, entry in enumerate(scorecard)}
    actionable = [f for f in findings if f.rating_hint != Rating.GREEN]
    clean = [f for f in findings if f.rating_hint == Rating.GREEN]

    def sort_key(finding: Finding) -> tuple[int, int, int]:
        return (
            area_order.get(finding.area, 99),
            _rating_rank(finding.rating_hint),
            _severity_rank(finding.severity),
        )

    return sorted(actionable, key=sort_key) + sorted(clean, key=sort_key)


def _top_findings(
    findings: list[Finding], scorecard: list[ScorecardEntry]
) -> list[str]:
    candidates = [
        f
        for f in findings
        if f.rating_hint in {Rating.RED, Rating.YELLOW} and "clean" not in f.tags
    ]
    candidates.sort(
        key=lambda f: (_rating_rank(f.rating_hint), _severity_rank(f.severity), f.title)
    )
    top = [f"{f.title}. {f.impact}" for f in candidates[:3]]
    if top:
        return top

    assessed = [s for s in scorecard if _is_assessed(s) and s.rating != Rating.GREEN]
    return [f"{s.area}: {s.summary}" for s in assessed[:3]] or [
        "Automated scan did not surface material issues in the covered areas."
    ]


def _recommendation(
    scorecard: list[ScorecardEntry],
    findings: list[Finding],
    include_costs: bool,
) -> tuple[str, str]:
    assessed = [s for s in scorecard if _is_assessed(s)]
    reds = [s for s in assessed if s.rating == Rating.RED]
    yellows = [s for s in assessed if s.rating == Rating.YELLOW]
    holdback = (
        _estimate_holdback(findings, reds, yellows) if include_costs else HOLDBACK_UNAVAILABLE
    )

    if reds:
        areas = ", ".join(s.area for s in reds)
        if include_costs:
            text = (
                f"proceed, conditional on resolving red items before closing "
                f"({areas}) and holding back an estimated {holdback} of remediation "
                f"cost in price or escrow. The scanned platform signals do not by "
                f"themselves show a full rebuild is required."
            )
        else:
            text = (
                f"proceed, conditional on resolving red items before closing "
                f"({areas}). Remediation cost bands are omitted because no deal "
                f"context was supplied."
            )
        return text, holdback

    if yellows:
        if include_costs:
            text = (
                f"proceed, with yellow items priced into the first 100 days and an "
                f"estimated {holdback} remediation holdback in price or escrow. No "
                f"red blockers were raised by this automated pass."
            )
        else:
            text = (
                "proceed, with yellow items tracked in a 100-day plan. No red blockers "
                "were raised by this automated pass. Remediation cost bands are omitted "
                "because no deal context was supplied."
            )
        return text, holdback

    text = (
        "proceed. Automated scan found no red or yellow blockers in covered areas. "
        "Still complete interviews and data-room review before relying on this alone."
    )
    return text, holdback


def _estimate_holdback(
    findings: list[Finding], reds: list[ScorecardEntry], yellows: list[ScorecardEntry]
) -> str:
    # Only assessed findings. Not assessed areas never contribute.
    assessed_findings = [f for f in findings if f.area not in NOT_ASSESSED_AREAS]
    high = sum(
        1
        for f in assessed_findings
        if f.severity == Severity.HIGH and f.rating_hint != Rating.GREEN
    )
    medium = sum(
        1
        for f in assessed_findings
        if f.severity == Severity.MEDIUM and f.rating_hint != Rating.GREEN
    )
    low = sum(
        1
        for f in assessed_findings
        if f.severity == Severity.LOW and f.rating_hint != Rating.GREEN
    )

    low_k = 40 * high + 25 * medium + 10 * low + 20 * len(reds) + 10 * len(yellows)
    high_k = 80 * high + 45 * medium + 20 * low + 40 * len(reds) + 20 * len(yellows)
    low_k = max(low_k, 50 if (reds or yellows) else 0)
    high_k = max(high_k, low_k + 50 if (reds or yellows) else 0)
    if low_k == 0 and high_k == 0:
        return "$0 (no automated remediation holdback suggested)"
    return f"${low_k}K to ${high_k}K"


def _deal_questions(
    deal: DealContext,
    scorecard: list[ScorecardEntry],
    findings: list[Finding],
    include_costs: bool,
) -> list[DealQuestionAnswer]:
    by_area = {s.area: s for s in scorecard if _is_assessed(s)}
    security = by_area.get("Security and compliance")
    infra = by_area.get("Infrastructure and cost")
    arch = by_area.get("Architecture and scalability")
    deps = by_area.get("Dependencies and licenses")
    team = by_area.get("Team and process")

    cost_answer = (
        _estimate_holdback(
            findings,
            [s for s in by_area.values() if s.rating == Rating.RED],
            [s for s in by_area.values() if s.rating == Rating.YELLOW],
        )
        if include_costs
        else HOLDBACK_UNAVAILABLE
    )
    cost_basis = (
        "Estimated from severity-weighted assessed findings only, not vendor quotes."
        if include_costs
        else "Deal context was not supplied, so cost bands are withheld."
    )

    defaults = [
        DealQuestionAnswer(
            question="Can the platform support planned growth without a rebuild?",
            answer=_growth_answer(arch, infra),
            basis=_basis_for([arch, infra], findings),
        ),
        DealQuestionAnswer(
            question="Are dependency and license rights clear enough for the current product model?",
            answer=_rights_answer(deps),
            basis=_basis_for([deps], findings),
        ),
        DealQuestionAnswer(
            question="Is the security posture adequate for enterprise customers?",
            answer=_partly_or_yes(security),
            basis=_basis_for([security], findings),
        ),
        DealQuestionAnswer(
            question="Are delivery process and team concentration risks manageable?",
            answer=_partly_or_yes(team),
            basis=_basis_for([team], findings),
        ),
        DealQuestionAnswer(
            question="What will material fixes cost in the first 100 days?",
            answer=cost_answer,
            basis=cost_basis,
        ),
    ]

    if not deal.deal_questions:
        return defaults

    custom: list[DealQuestionAnswer] = []
    for item in deal.deal_questions:
        question = item["question"]
        answer = item.get("answer") or ""
        basis = item.get("basis") or ""
        if not answer:
            matched = next(
                (d for d in defaults if _overlap(question, d.question)),
                defaults[0],
            )
            answer = matched.answer
            basis = basis or matched.basis
        custom.append(DealQuestionAnswer(question=question, answer=answer, basis=basis))
    return custom


def _overlap(a: str, b: str) -> bool:
    a_words = {w for w in a.lower().split() if len(w) > 4}
    b_words = {w for w in b.lower().split() if len(w) > 4}
    return bool(a_words & b_words)


def _growth_answer(
    arch: ScorecardEntry | None, infra: ScorecardEntry | None
) -> str:
    ratings = [e.rating for e in (arch, infra) if e and _is_assessed(e)]
    if any(r == Rating.RED for r in ratings):
        return "Unclear until red infrastructure items are cleared"
    if not ratings or all(r == Rating.GREEN for r in ratings):
        return "Likely yes, based on scanned signals"
    return "Yes, with targeted work"


def _rights_answer(deps: ScorecardEntry | None) -> str:
    if deps is None or not _is_assessed(deps):
        return "Needs data-room confirmation"
    if deps.rating == Rating.RED:
        return "No / at risk"
    if deps.rating == Rating.YELLOW:
        return "Partly"
    return "Yes, based on scanned signals"


def _partly_or_yes(entry: ScorecardEntry | None) -> str:
    if entry is None or not _is_assessed(entry):
        return "Needs interviews"
    if entry.rating == Rating.RED:
        return "No"
    if entry.rating == Rating.YELLOW:
        return "Partly"
    return "Yes"


def _basis_for(
    entries: list[ScorecardEntry | None], findings: list[Finding]
) -> str:
    areas = [e.area for e in entries if e and _is_assessed(e)]
    relevant = [f.title for f in findings if f.area in areas and f.rating_hint != Rating.GREEN]
    if relevant:
        return "; ".join(relevant[:3])
    if areas:
        return f"Scorecard: {', '.join(areas)}"
    return "Insufficient automated evidence"


def _deal_risks(findings: list[Finding], include_costs: bool) -> list[DealRisk]:
    risks: list[DealRisk] = []
    actionable = [
        f
        for f in findings
        if f.area not in NOT_ASSESSED_AREAS
        and f.rating_hint in {Rating.RED, Rating.YELLOW}
        and "clean" not in f.tags
    ]
    actionable.sort(key=lambda f: (_rating_rank(f.rating_hint), _severity_rank(f.severity)))

    for finding in actionable[:8]:
        if finding.rating_hint == Rating.RED:
            term = "Closing condition: remediate and provide evidence before close"
        elif finding.severity == Severity.HIGH:
            term = "Pre-closing fix preferred; otherwise escrow against 100-day plan"
        elif finding.severity == Severity.MEDIUM:
            term = "Covenant or use-of-proceeds commitment within 100 days"
        else:
            term = "Track in 100-day plan. Reflect in operating model if cost-related"

        if include_costs:
            cost = {
                Severity.HIGH: "$40K to $120K",
                Severity.MEDIUM: "$25K to $80K",
                Severity.LOW: "$10K to $40K",
            }[finding.severity]
        else:
            cost = "Not estimated"

        risks.append(
            DealRisk(
                risk=finding.title,
                severity=finding.severity,
                deal_term=term,
                cost_estimate=cost,
            )
        )
    return risks


def _remediation_plan(
    findings: list[Finding], scorecard: list[ScorecardEntry]
) -> list[RemediationStep]:
    steps: list[RemediationStep] = []
    reds = [
        f
        for f in findings
        if f.area not in NOT_ASSESSED_AREAS
        and f.rating_hint == Rating.RED
        and "clean" not in f.tags
    ]
    yellows = [
        f
        for f in findings
        if f.area not in NOT_ASSESSED_AREAS
        and f.rating_hint == Rating.YELLOW
        and "clean" not in f.tags
    ]

    for finding in reds:
        steps.append(
            RemediationStep(
                days="Before closing",
                action=finding.recommendation,
                owner=_owner_for(finding),
                done_when=f"Evidence attached that '{finding.title}' is cleared",
            )
        )

    if yellows:
        buckets: list[tuple[str, list[Finding]]] = [
            ("1 to 30", yellows[0:1]),
            ("31 to 60", yellows[1:3]),
            ("61 to 100", list(yellows[3:])),
        ]
        placed = {id(f) for _, group in buckets for f in group}
        for finding in yellows:
            if id(finding) not in placed:
                buckets[-1][1].append(finding)

        for days, group in buckets:
            for finding in group:
                steps.append(
                    RemediationStep(
                        days=days,
                        action=finding.recommendation,
                        owner=_owner_for(finding),
                        done_when=f"'{finding.title}' verified in follow-up scan or review",
                    )
                )

    if not steps:
        steps.append(
            RemediationStep(
                days="1 to 30",
                action=(
                    "Complete interviews and data-room review for areas marked "
                    "Not assessed"
                ),
                owner="Diligence lead",
                done_when="Not assessed areas have primary evidence notes",
            )
        )
        for entry in scorecard:
            if entry.rating == Rating.NOT_ASSESSED:
                steps.append(
                    RemediationStep(
                        days="31 to 60",
                        action=f"Diligence deep-dive on {entry.area}",
                        owner="Diligence lead",
                        done_when=f"{entry.area} rated from primary evidence",
                    )
                )
    return steps


def _owner_for(finding: Finding) -> str:
    if finding.area in {"Security and compliance"}:
        return "CTO / security lead"
    if finding.area in {"Infrastructure and cost", "Architecture and scalability"}:
        return "Platform engineer"
    if finding.area in {"Dependencies and licenses"}:
        return "Engineering lead / counsel"
    if finding.area in {"Team and process"}:
        return "CTO"
    return "Engineering lead"


def _methods_and_limitations(
    config: ScanConfig,
    results: list[ScanResult],
    include_costs: bool,
) -> tuple[list[MethodNote], list[str]]:
    methods = [
        MethodNote(
            category="Repository scan",
            detail=(
                f"Read-only scan of {display_repo_path(config.repo_path)} for dependencies, "
                f"licenses, secrets, CI/process signals, and infrastructure-as-code."
            ),
        )
    ]
    for result in results:
        for note in result.notes:
            methods.append(MethodNote(category=result.name, detail=redact(note)))

    limitations = [
        "This is an automated first-pass snapshot, not a full diligence engagement.",
        "License findings are pattern-based and need counsel confirmation.",
        "No penetration test was performed.",
        "Areas marked Not assessed (data pipelines, models, billing) are outside "
        "this scan and are excluded from the score and any cost bands.",
    ]
    if include_costs:
        limitations.append(
            "Cost estimates are ranges based on severity heuristics for assessed "
            "findings only, not vendor quotes."
        )
    else:
        limitations.append(
            "Remediation dollar figures were withheld because no deal context "
            "file was supplied."
        )
    if config.skip_aws:
        limitations.append("Live AWS posture checks were skipped by configuration.")
    elif not any(
        r.name == "infrastructure" and "AWS caller identity" in " ".join(r.notes)
        for r in results
    ):
        limitations.append(
            "Live AWS posture may be incomplete if credentials or CLI access were unavailable."
        )
    return methods, limitations
