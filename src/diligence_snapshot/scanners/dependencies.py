"""Dependency and license scanning across common ecosystems."""

from __future__ import annotations

import json
import re
from pathlib import Path

from diligence_snapshot.config import ScanConfig
from diligence_snapshot.models import Finding, Rating, Severity
from diligence_snapshot.scanners.base import ScanResult, Scanner
from diligence_snapshot.util import iter_files, plural, read_text_safe

RESTRICTIVE_LICENSE_MARKERS = (
    "agpl",
    "gpl-3",
    "gplv3",
    "gpl-2",
    "gplv2",
    "sspl",
    "busl",
    "bsl",
    "commons clause",
    "commercial",
)

MANIFEST_NAMES = {
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "requirements.txt",
    "pyproject.toml",
    "poetry.lock",
    "pipfile",
    "pipfile.lock",
    "go.mod",
    "go.sum",
    "cargo.toml",
    "cargo.lock",
    "gemfile",
    "gemfile.lock",
    "composer.json",
    "composer.lock",
}


class DependencyScanner(Scanner):
    name = "dependencies"

    def scan(self, config: ScanConfig) -> ScanResult:
        root = config.repo_path.resolve()
        findings: list[Finding] = []
        notes: list[str] = []
        metrics: dict[str, object] = {}

        manifests = [
            p
            for p in iter_files(root, names=MANIFEST_NAMES, max_files=200)
            if p.name.lower() in MANIFEST_NAMES
        ]
        metrics["manifest_count"] = len(manifests)

        if not manifests:
            findings.append(
                Finding(
                    area="Dependencies and licenses",
                    title="No dependency manifests found",
                    evidence=(
                        "Scan found no package.json, pyproject.toml, requirements.txt, "
                        "go.mod, Cargo.toml, or similar manifests under the repository root."
                    ),
                    impact=(
                        "License and supply-chain risk cannot be assessed from declared "
                        "dependencies. Buyers may need broader access to private package registries."
                    ),
                    recommendation=(
                        "Confirm dependency sources with engineering and re-run against "
                        "the primary application repositories."
                    ),
                    severity=Severity.MEDIUM,
                    rating_hint=Rating.YELLOW,
                    tags=["dependencies", "coverage"],
                )
            )
            notes.append("No dependency manifests detected.")
            return ScanResult(self.name, findings, notes, metrics)

        ecosystems = sorted({_ecosystem_for(p) for p in manifests})
        metrics["ecosystems"] = ecosystems
        notes.append(
            f"Detected {plural(len(manifests), 'manifest')} across "
            f"{', '.join(ecosystems)}."
        )

        lock_gaps = _missing_lockfiles(root, manifests)
        if lock_gaps:
            findings.append(
                Finding(
                    area="Dependencies and licenses",
                    title="Dependency lockfiles missing for one or more ecosystems",
                    evidence=(
                        "Manifests without corresponding lockfiles: "
                        + ", ".join(lock_gaps)
                        + "."
                    ),
                    impact=(
                        "Builds may pull different transitive versions over time, which "
                        "complicates reproducibility and vulnerability triage during diligence."
                    ),
                    recommendation=(
                        "Commit lockfiles for every production ecosystem and pin CI installs "
                        "to locked resolutions."
                    ),
                    severity=Severity.MEDIUM,
                    rating_hint=Rating.YELLOW,
                    tags=["dependencies", "lockfile"],
                )
            )

        unpinned = _unpinned_python_requirements(root)
        if unpinned:
            sample = ", ".join(unpinned[:8])
            more = "" if len(unpinned) <= 8 else f" and {len(unpinned) - 8} more"
            findings.append(
                Finding(
                    area="Dependencies and licenses",
                    title="Unpinned Python requirements detected",
                    evidence=f"Unpinned or loosely pinned packages include {sample}{more}.",
                    impact=(
                        "Unpinned installs make historical builds and vulnerability status "
                        "harder to reconstruct for diligence and incident response."
                    ),
                    recommendation=(
                        "Pin direct dependencies and prefer a lockfile (poetry.lock, "
                        "uv.lock, or pip-tools) for production environments."
                    ),
                    severity=Severity.LOW,
                    rating_hint=Rating.YELLOW,
                    tags=["dependencies", "pinning"],
                )
            )

        restrictive = _restrictive_licenses(root, manifests)
        metrics["restrictive_license_hits"] = len(restrictive)
        if restrictive:
            sample = "; ".join(restrictive[:5])
            findings.append(
                Finding(
                    area="Dependencies and licenses",
                    title="Restrictive or copyleft license signals in dependencies",
                    evidence=(
                        "License markers associated with AGPL, GPL, SSPL, BSL, or similar "
                        f"terms were found: {sample}."
                    ),
                    impact=(
                        "Copyleft or source-available terms can constrain distribution, "
                        "embedding, or SaaS use and may require counsel review before closing."
                    ),
                    recommendation=(
                        "Inventory affected packages, confirm actual license text, and "
                        "decide whether to replace, isolate, or obtain commercial terms "
                        "before closing if redistribution risk is material."
                    ),
                    severity=Severity.HIGH,
                    rating_hint=Rating.RED,
                    tags=["dependencies", "license", "ip"],
                )
            )

        root_license = _find_root_license(root)
        metrics["has_root_license"] = root_license is not None
        if root_license is None:
            findings.append(
                Finding(
                    area="Dependencies and licenses",
                    title="Repository root has no LICENSE file",
                    evidence=(
                        "No LICENSE, LICENSE.md, or COPYING file was found at the "
                        "repository root."
                    ),
                    impact=(
                        "Unclear outbound licensing complicates IP diligence and customer "
                        "contract schedules that require open-source disclosures."
                    ),
                    recommendation=(
                        "Add an explicit root license and maintain an SBOM or NOTICE file "
                        "for third-party components."
                    ),
                    severity=Severity.MEDIUM,
                    rating_hint=Rating.YELLOW,
                    tags=["license", "ip"],
                )
            )

        if not findings:
            findings.append(
                Finding(
                    area="Dependencies and licenses",
                    title="Dependency manifests present with no high-severity license flags",
                    evidence=(
                        f"Scanned {plural(len(manifests), 'manifest')} across "
                        f"{', '.join(ecosystems)}. No restrictive license markers or "
                        "missing-lockfile gaps were flagged at this pass."
                    ),
                    impact="No immediate dependency or license blocker from automated scan.",
                    recommendation=(
                        "Keep lockfiles current and run a licensed SBOM tool before close "
                        "for counsel-ready inventory."
                    ),
                    severity=Severity.LOW,
                    rating_hint=Rating.GREEN,
                    tags=["dependencies", "clean"],
                )
            )

        return ScanResult(self.name, findings, notes, metrics)


def _ecosystem_for(path: Path) -> str:
    name = path.name.lower()
    if name in {"package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"}:
        return "node"
    if name in {
        "requirements.txt",
        "pyproject.toml",
        "poetry.lock",
        "pipfile",
        "pipfile.lock",
    }:
        return "python"
    if name in {"go.mod", "go.sum"}:
        return "go"
    if name in {"cargo.toml", "cargo.lock"}:
        return "rust"
    if name in {"gemfile", "gemfile.lock"}:
        return "ruby"
    if name in {"composer.json", "composer.lock"}:
        return "php"
    return "other"


def _missing_lockfiles(root: Path, manifests: list[Path]) -> list[str]:
    gaps: list[str] = []
    names = {p.name.lower() for p in manifests}
    rel = {str(p.relative_to(root)): p for p in manifests}

    if any(n == "package.json" for n in names) and not any(
        n in names for n in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml")
    ):
        gaps.append("Node (package.json without lockfile)")

    if "pyproject.toml" in names and "poetry.lock" not in names:
        # poetry.lock is only required when poetry is used. Still note if requirements are loose.
        pyprojects = [p for p in manifests if p.name.lower() == "pyproject.toml"]
        for path in pyprojects:
            text = read_text_safe(path).lower()
            if "[tool.poetry]" in text and "poetry.lock" not in names:
                gaps.append(f"Python poetry ({path.relative_to(root)} without poetry.lock)")
                break

    if "go.mod" in names and "go.sum" not in names:
        gaps.append("Go (go.mod without go.sum)")

    if "cargo.toml" in names and "cargo.lock" not in names:
        gaps.append("Rust (Cargo.toml without Cargo.lock)")

    _ = rel  # reserved for future path-aware pairing
    return gaps


def _unpinned_python_requirements(root: Path) -> list[str]:
    unpinned: list[str] = []
    for path in iter_files(root, names={"requirements.txt"}, max_files=50):
        for line in read_text_safe(path).splitlines():
            raw = line.strip()
            if not raw or raw.startswith("#") or raw.startswith("-"):
                continue
            pkg = raw.split(";")[0].strip()
            if not re.search(r"(==|===|@)", pkg):
                unpinned.append(f"{path.relative_to(root)}:{pkg}")
    return unpinned


def _restrictive_licenses(root: Path, manifests: list[Path]) -> list[str]:
    hits: list[str] = []
    for path in manifests:
        name = path.name.lower()
        text = read_text_safe(path)
        lowered = text.lower()

        if name == "package.json":
            hits.extend(_licenses_from_package_json(path, root, text))
            continue

        if name == "pyproject.toml":
            for marker in RESTRICTIVE_LICENSE_MARKERS:
                if marker in lowered and "license" in lowered:
                    hits.append(f"{path.relative_to(root)} mentions '{marker}'")
            continue

        if name in {"cargo.toml", "go.mod"}:
            for marker in RESTRICTIVE_LICENSE_MARKERS:
                if marker in lowered:
                    hits.append(f"{path.relative_to(root)} mentions '{marker}'")

    # Also scan common NOTICE / third-party files
    for path in iter_files(
        root,
        names={"notice", "notice.md", "notice.txt", "third-party-notices.txt", "licenses.md"},
        max_files=20,
    ):
        lowered = read_text_safe(path).lower()
        for marker in RESTRICTIVE_LICENSE_MARKERS:
            if marker in lowered:
                hits.append(f"{path.relative_to(root)} mentions '{marker}'")
                break

    # Deduplicate while preserving order
    seen: set[str] = set()
    unique: list[str] = []
    for hit in hits:
        if hit not in seen:
            seen.add(hit)
            unique.append(hit)
    return unique


def _licenses_from_package_json(path: Path, root: Path, text: str) -> list[str]:
    hits: list[str] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return hits

    license_field = data.get("license")
    licenses = []
    if isinstance(license_field, str):
        licenses.append(license_field)
    elif isinstance(license_field, dict) and license_field.get("type"):
        licenses.append(str(license_field["type"]))

    for lic in licenses:
        if any(marker in lic.lower() for marker in RESTRICTIVE_LICENSE_MARKERS):
            hits.append(f"{path.relative_to(root)} license={lic}")

    # dependencies themselves rarely embed licenses in package.json of the app.
    # Still check nested "licenses" arrays some projects include.
    nested = data.get("licenses")
    if isinstance(nested, list):
        for item in nested:
            if isinstance(item, dict):
                lic = str(item.get("type") or item.get("license") or "")
            else:
                lic = str(item)
            if any(marker in lic.lower() for marker in RESTRICTIVE_LICENSE_MARKERS):
                hits.append(f"{path.relative_to(root)} licenses[]={lic}")
    return hits


def _find_root_license(root: Path) -> Path | None:
    candidates = (
        "LICENSE",
        "LICENSE.md",
        "LICENSE.txt",
        "COPYING",
        "COPYING.md",
        "LICENCE",
        "LICENCE.md",
    )
    for name in candidates:
        path = root / name
        if path.is_file():
            return path
    return None
