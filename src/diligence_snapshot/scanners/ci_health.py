"""CI configuration, process signals, and key-person risk scanning."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from diligence_snapshot.config import ScanConfig
from diligence_snapshot.models import Finding, Rating, Severity
from diligence_snapshot.scanners.base import ScanResult, Scanner
from diligence_snapshot.util import is_git_repo, iter_files, plural, read_text_safe, run_command, run_json, which


class CIHealthScanner(Scanner):
    name = "ci_health"

    def scan(self, config: ScanConfig) -> ScanResult:
        root = config.repo_path.resolve()
        findings: list[Finding] = []
        notes: list[str] = []
        metrics: dict[str, object] = {}

        ci_files = _detect_ci_files(root)
        metrics["ci_files"] = [str(p.relative_to(root)) for p in ci_files]
        has_tests = _has_tests(root)
        metrics["has_tests"] = has_tests
        has_codeowners = (root / "CODEOWNERS").is_file() or (
            root / ".github" / "CODEOWNERS"
        ).is_file()
        metrics["has_codeowners"] = has_codeowners
        has_dependabot = (root / ".github" / "dependabot.yml").is_file() or (
            root / ".github" / "dependabot.yaml"
        ).is_file()
        has_renovate = (root / "renovate.json").is_file() or (
            root / ".github" / "renovate.json"
        ).is_file()
        metrics["dependency_updates"] = has_dependabot or has_renovate

        if not ci_files:
            findings.append(
                Finding(
                    area="Team and process",
                    title="No CI configuration detected",
                    evidence=(
                        "No GitHub Actions, GitLab CI, CircleCI, Buildkite, Jenkinsfile, "
                        "or Azure Pipelines config was found."
                    ),
                    impact=(
                        "Without CI, merge quality depends on individual discipline and "
                        "increases regression risk as the team grows."
                    ),
                    recommendation=(
                        "Add CI on every merge with lint, tests, and dependency/secret "
                        "scanning before closing process gaps."
                    ),
                    severity=Severity.HIGH,
                    rating_hint=Rating.RED,
                    tags=["ci", "process"],
                )
            )
        else:
            notes.append(
                "CI configs: "
                + ", ".join(str(p.relative_to(root)) for p in ci_files[:8])
            )
            weak = _weak_ci_signals(ci_files)
            if weak and not has_tests:
                findings.append(
                    Finding(
                        area="Team and process",
                        title="CI present but test execution is unclear",
                        evidence=(
                            "CI config files exist, yet no conventional test directories or "
                            "test commands were detected in workflows or the tree. "
                            + ("Signals: " + "; ".join(weak) if weak else "")
                        ),
                        impact=(
                            "CI that does not gate on tests provides weak assurance for "
                            "growth-plan changes after closing."
                        ),
                        recommendation=(
                            "Ensure every protected branch requires a green test job and "
                            "publish coverage trends for critical services."
                        ),
                        severity=Severity.MEDIUM,
                        rating_hint=Rating.YELLOW,
                        tags=["ci", "tests"],
                    )
                )

        if not has_tests:
            findings.append(
                Finding(
                    area="Team and process",
                    title="Automated test suite not clearly present",
                    evidence=(
                        "No tests/, test/, *_test.go, or pytest/jest style indicators "
                        "were found in the scanned tree."
                    ),
                    impact=(
                        "Low automated coverage raises change risk and extends diligence "
                        "follow-up when validating scalability claims."
                    ),
                    recommendation=(
                        "Establish a minimum CI-gated unit/integration suite for core paths."
                    ),
                    severity=Severity.MEDIUM,
                    rating_hint=Rating.YELLOW,
                    tags=["tests"],
                )
            )

        if not has_codeowners:
            findings.append(
                Finding(
                    area="Team and process",
                    title="CODEOWNERS not configured",
                    evidence="No CODEOWNERS file was found at repo root or under .github/.",
                    impact=(
                        "Without owners, reviews can concentrate on a few people and "
                        "critical paths can merge without domain review."
                    ),
                    recommendation=(
                        "Add CODEOWNERS for core packages and require review on protected branches."
                    ),
                    severity=Severity.LOW,
                    rating_hint=Rating.YELLOW,
                    tags=["process", "codeowners"],
                )
            )

        if not (has_dependabot or has_renovate):
            findings.append(
                Finding(
                    area="Team and process",
                    title="No automated dependency update bot configured",
                    evidence="Neither Dependabot nor Renovate config was detected.",
                    impact=(
                        "Security patches and lockfile drift may lag, increasing vulnerability "
                        "exposure between releases."
                    ),
                    recommendation=(
                        "Enable Dependabot or Renovate for production ecosystems with "
                        "grouped, reviewed update PRs."
                    ),
                    severity=Severity.LOW,
                    rating_hint=Rating.YELLOW,
                    tags=["dependencies", "process"],
                )
            )

        if is_git_repo(root):
            bus = _bus_factor(root)
            metrics.update(bus)
            top_share = float(bus.get("top_author_share", 0.0))
            top_author = str(bus.get("top_author", "unknown"))
            if top_share >= 0.7 and int(bus.get("commit_count", 0)) >= 10:
                findings.append(
                    Finding(
                        area="Team and process",
                        title="High key-person concentration in commit history",
                        evidence=(
                            f"{top_author} authored about {top_share:.0%} of the last "
                            f"{bus.get('commit_count')} commits "
                            f"({bus.get('author_count')} authors total)."
                        ),
                        impact=(
                            "Losing a dominant contributor can stall delivery and knowledge "
                            "transfer, a common yellow finding in diligence scorecards."
                        ),
                        recommendation=(
                            "Plan retention for critical contributors, pair on core modules, "
                            "and document operational runbooks before or at closing."
                        ),
                        severity=Severity.MEDIUM,
                        rating_hint=Rating.YELLOW,
                        tags=["team", "bus-factor"],
                    )
                )

            if not config.skip_gh and which("gh"):
                gh_notes, gh_findings = _github_health(root)
                notes.extend(gh_notes)
                findings.extend(gh_findings)
            elif not config.skip_gh:
                notes.append("GitHub CLI (gh) not available. Live Actions checks skipped.")
        else:
            notes.append("Not a git repository. Contributor and live CI checks skipped.")

        if ci_files and has_tests and not any(
            f.rating_hint in {Rating.RED, Rating.YELLOW} and "ci" in f.tags for f in findings
        ):
            # Positive process signal when basics look solid and no red CI issues
            if not any(f.area == "Team and process" and f.rating_hint == Rating.RED for f in findings):
                pass

        if not findings:
            findings.append(
                Finding(
                    area="Team and process",
                    title="CI and process basics look healthy",
                    evidence=(
                        f"Found {plural(len(ci_files), 'CI config')}, tests present="
                        f"{has_tests}, CODEOWNERS={has_codeowners}."
                    ),
                    impact="No immediate process blocker from automated scan.",
                    recommendation=(
                        "Keep branch protection and required checks enforced as the team grows."
                    ),
                    severity=Severity.LOW,
                    rating_hint=Rating.GREEN,
                    tags=["ci", "clean"],
                )
            )

        return ScanResult(self.name, findings, notes, metrics)


def _detect_ci_files(root: Path) -> list[Path]:
    found: list[Path] = []
    workflows = root / ".github" / "workflows"
    if workflows.is_dir():
        found.extend(sorted(workflows.glob("*.yml")))
        found.extend(sorted(workflows.glob("*.yaml")))
    for rel in (
        ".gitlab-ci.yml",
        ".circleci/config.yml",
        "Jenkinsfile",
        "bitbucket-pipelines.yml",
        "azure-pipelines.yml",
        "buildkite.yml",
        ".buildkite/pipeline.yml",
    ):
        path = root / rel
        if path.is_file():
            found.append(path)
    return found


def _has_tests(root: Path) -> bool:
    if (root / "tests").is_dir() or (root / "test").is_dir() or (root / "spec").is_dir():
        return True
    markers = (
        "pytest.ini",
        "conftest.py",
        "phpunit.xml",
        "jest.config.js",
        "jest.config.ts",
        "vitest.config.ts",
        "vitest.config.js",
    )
    if any((root / name).is_file() for name in markers):
        return True
    sample = iter_files(
        root,
        suffixes={".py", ".go", ".js", ".ts", ".rs"},
        max_files=400,
    )
    for path in sample:
        name = path.name.lower()
        if name.startswith("test_") or name.endswith("_test.py") or name.endswith("_test.go"):
            return True
        if name.endswith(".test.js") or name.endswith(".test.ts") or name.endswith("_spec.rb"):
            return True
    return False


def _weak_ci_signals(ci_files: list[Path]) -> list[str]:
    weak: list[str] = []
    for path in ci_files:
        text = read_text_safe(path).lower()
        if "test" not in text and "pytest" not in text and "jest" not in text:
            weak.append(f"{path.name} has no obvious test step")
    return weak


def _bus_factor(root: Path) -> dict[str, object]:
    result = run_command(["git", "log", "--pretty=format:%an", "-n500"], cwd=root)
    if result.returncode != 0 or not result.stdout.strip():
        return {"commit_count": 0, "author_count": 0, "top_author_share": 0.0, "top_author": ""}
    authors = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    counts = Counter(authors)
    total = len(authors)
    top_author, top_count = counts.most_common(1)[0]
    return {
        "commit_count": total,
        "author_count": len(counts),
        "top_author": top_author,
        "top_author_share": top_count / total if total else 0.0,
    }


def _github_health(root: Path) -> tuple[list[str], list[Finding]]:
    notes: list[str] = []
    findings: list[Finding] = []

    remote = run_command(["git", "remote", "get-url", "origin"], cwd=root)
    if remote.returncode != 0:
        notes.append("No git remote named origin. Skipping GitHub Actions query.")
        return notes, findings

    runs = run_json(
        ["gh", "run", "list", "--limit", "10", "--json", "conclusion,status,name,createdAt"],
        cwd=root,
        timeout=45,
    )
    if runs is None:
        notes.append("Unable to query GitHub Actions via gh. Check auth or network.")
        return notes, findings

    if not isinstance(runs, list) or not runs:
        notes.append("No recent GitHub Actions runs returned.")
        return notes, findings

    failed = [
        r
        for r in runs
        if isinstance(r, dict) and r.get("conclusion") in {"failure", "timed_out", "cancelled"}
    ]
    notes.append(f"GitHub Actions: reviewed {len(runs)} recent runs, {len(failed)} failed.")
    if len(failed) >= 3:
        names = ", ".join(str(r.get("name", "unnamed")) for r in failed[:3])
        findings.append(
            Finding(
                area="Team and process",
                title="Recent CI runs show repeated failures",
                evidence=(
                    f"{len(failed)} of the last {len(runs)} GitHub Actions runs ended "
                    f"unsuccessfully. Examples: {names}."
                ),
                impact=(
                    "Unreliable CI weakens merge gates and raises delivery risk during "
                    "post-close change programs."
                ),
                recommendation=(
                    "Stabilize failing workflows and make required checks blocking on "
                    "the default branch before closing process items."
                ),
                severity=Severity.MEDIUM,
                rating_hint=Rating.YELLOW,
                tags=["ci", "github"],
            )
        )
    return notes, findings
