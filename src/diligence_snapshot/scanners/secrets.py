"""Secret scanning across working tree and recent git history."""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path

from diligence_snapshot.config import ScanConfig
from diligence_snapshot.models import Finding, Rating, Severity
from diligence_snapshot.scanners.base import ScanResult, Scanner
from diligence_snapshot.util import is_git_repo, iter_files, plural, read_text_safe, redact, run_command

# Official AWS documentation example keys. Still useful in fixtures, not live secrets.
# Split at runtime so this source file does not itself look like a leaked keystore.
AWS_EXAMPLE_KEYS = {
    "AKIA" + "IOSFODNN7EXAMPLE",
    "AKIA" + "I44QH8DHBEXAMPLE",
}

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("github_pat", re.compile(r"ghp_[A-Za-z0-9]{36,}")),
    ("github_fine_grained", re.compile(r"github_pat_[A-Za-z0-9_]{20,}")),
    ("slack_token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("stripe_live", re.compile(r"sk_live_[A-Za-z0-9]{10,}")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    (
        "db_url_password",
        re.compile(
            r"(?i)(?:postgres|mysql|mongodb|redis)(?:\+[^:]+)?://"
            r"[^:\s/]+:[^@\s/]+@"
        ),
    ),
    (
        "generic_assignment",
        re.compile(
            r"(?i)\b(?:[A-Za-z_][A-Za-z0-9_]*_)?"
            r"(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|"
            r"client[_-]?secret|private[_-]?key|secret|token)"
            r"\b\s*[:=]\s*['\"][^'\"]{8,}['\"]"
        ),
    ),
    (
        "password_assignment",
        re.compile(
            r"(?i)\b(?:[A-Za-z_][A-Za-z0-9_]*_)?(?:password|passwd|pwd)\b"
            r"\s*[:=]\s*(?:['\"][^'\"]{4,}['\"]|\S{4,})"
        ),
    ),
]

TEXT_SUFFIXES = {
    ".py",
    ".js",
    ".ts",
    ".tsx",
    ".jsx",
    ".go",
    ".rs",
    ".java",
    ".rb",
    ".php",
    ".env",
    ".yml",
    ".yaml",
    ".json",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".sh",
    ".tf",
    ".md",
    ".txt",
    ".xml",
    ".properties",
}


class SecretsScanner(Scanner):
    name = "secrets"

    def scan(self, config: ScanConfig) -> ScanResult:
        root = config.repo_path.resolve()
        findings: list[Finding] = []
        notes: list[str] = []
        metrics: dict[str, object] = {}

        working_hits = _scan_working_tree(root)
        history_hits = _scan_git_history(root, config.max_commits) if is_git_repo(root) else []
        if not is_git_repo(root):
            notes.append("Path is not a git repository. History scan skipped.")

        tracked_env = _tracked_env_files(root)
        gitignore_gaps = _gitignore_gaps(root)

        metrics["working_tree_hits"] = len(working_hits)
        metrics["history_hits"] = len(history_hits)
        metrics["tracked_env_files"] = len(tracked_env)

        if working_hits:
            sample = _format_hits(working_hits[:5])
            findings.append(
                Finding(
                    area="Security and compliance",
                    title="Potential secrets in the working tree",
                    evidence=(
                        f"Found {plural(len(working_hits), 'potential secret match', 'potential secret matches')} "
                        f"in tracked or present files. Examples: {sample}."
                    ),
                    impact=(
                        "Live credentials in source increase breach and SOC 2 exception risk, "
                        "and slow enterprise security reviews."
                    ),
                    recommendation=(
                        "Rotate affected credentials immediately, remove secrets from the "
                        "tree, and move them to a secret manager with short-lived access."
                    ),
                    severity=Severity.HIGH,
                    rating_hint=Rating.RED,
                    tags=["secrets", "working-tree"],
                )
            )

        if history_hits:
            sample = _format_hits(history_hits[:5])
            findings.append(
                Finding(
                    area="Security and compliance",
                    title="Potential secrets in git history",
                    evidence=(
                        f"Scanned up to {config.max_commits} commits and found "
                        f"{plural(len(history_hits), 'potential secret match', 'potential secret matches')}. "
                        f"Examples: {sample}."
                    ),
                    impact=(
                        "Revoked or live keys in history remain recoverable from clones and "
                        "forks. Enterprise buyers often treat this as a pre-close hygiene item."
                    ),
                    recommendation=(
                        "Rotate any credentials that ever appeared in history, document "
                        "rotation evidence, and consider history rewrite only with counsel "
                        "and coordinated clone invalidation."
                    ),
                    severity=Severity.HIGH,
                    rating_hint=Rating.RED,
                    tags=["secrets", "history"],
                )
            )

        if tracked_env:
            paths = ", ".join(tracked_env[:6])
            findings.append(
                Finding(
                    area="Security and compliance",
                    title="Environment files are tracked by git",
                    evidence=f"Tracked env-like files include {paths}.",
                    impact=(
                        "`.env` style files often hold production secrets and are a common "
                        "diligence finding in security scorecards."
                    ),
                    recommendation=(
                        "Untrack env files, add them to `.gitignore`, and rotate any values "
                        "that were committed."
                    ),
                    severity=Severity.MEDIUM,
                    rating_hint=Rating.YELLOW,
                    tags=["secrets", "env"],
                )
            )

        if gitignore_gaps:
            findings.append(
                Finding(
                    area="Security and compliance",
                    title="Secret-prone paths not ignored by git",
                    evidence=(
                        "`.gitignore` is missing common secret path patterns: "
                        + ", ".join(gitignore_gaps)
                        + "."
                    ),
                    impact="Future credentials are more likely to be committed accidentally.",
                    recommendation=(
                        "Add standard ignore rules for `.env*`, key material, and local "
                        "credential files, and enforce via pre-commit hooks."
                    ),
                    severity=Severity.LOW,
                    rating_hint=Rating.YELLOW,
                    tags=["secrets", "gitignore"],
                )
            )

        if not findings:
            findings.append(
                Finding(
                    area="Security and compliance",
                    title="No high-confidence secrets detected in scanned scope",
                    evidence=(
                        f"Working tree and up to {config.max_commits} commits were scanned "
                        "for common credential patterns. No matches met the threshold."
                    ),
                    impact="No immediate secret-exposure finding from automated patterns.",
                    recommendation=(
                        "Keep secret scanning in CI and prefer short-lived cloud credentials."
                    ),
                    severity=Severity.LOW,
                    rating_hint=Rating.GREEN,
                    tags=["secrets", "clean"],
                )
            )
            notes.append("No secret pattern matches in scanned scope.")

        return ScanResult(self.name, findings, notes, metrics)


def _scan_working_tree(root: Path) -> list[dict[str, str]]:
    hits: list[dict[str, str]] = []
    files = iter_files(root, suffixes=TEXT_SUFFIXES, max_files=1500)
    # Also include extensionless env files
    files.extend(iter_files(root, names={".env", ".env.local", ".env.production"}, max_files=50))
    seen_files = set()
    for path in files:
        if path in seen_files:
            continue
        seen_files.add(path)
        text = read_text_safe(path, max_bytes=400_000)
        for kind, pattern in SECRET_PATTERNS:
            for match in pattern.finditer(text):
                if _is_allowlisted(match.group(0)):
                    continue
                if kind == "generic_assignment" and not _looks_high_entropy(match.group(0)):
                    continue
                hits.append(
                    {
                        "kind": kind,
                        "location": str(path.relative_to(root)),
                        "snippet": _redacted_snippet(match.group(0)),
                    }
                )
                if len(hits) >= 50:
                    return hits
    return hits


def _scan_git_history(root: Path, max_commits: int) -> list[dict[str, str]]:
    result = run_command(
        ["git", "log", f"-n{max_commits}", "-p", "--pretty=format:commit %H"],
        cwd=root,
        timeout=120,
    )
    if result.returncode != 0:
        return []

    hits: list[dict[str, str]] = []
    current_commit = "unknown"
    for line in result.stdout.splitlines():
        if line.startswith("commit "):
            current_commit = line.split()[1][:12]
            continue
        # Only look at added lines to reduce noise from deletions
        if not line.startswith("+") or line.startswith("+++"):
            continue
        content = line[1:]
        for kind, pattern in SECRET_PATTERNS:
            match = pattern.search(content)
            if not match:
                continue
            if _is_allowlisted(match.group(0)):
                continue
            if kind == "generic_assignment" and not _looks_high_entropy(match.group(0)):
                continue
            hits.append(
                {
                    "kind": kind,
                    "location": f"commit {current_commit}",
                    "snippet": _redacted_snippet(match.group(0)),
                }
            )
            if len(hits) >= 50:
                return hits
    return hits


def _is_allowlisted(value: str) -> bool:
    return any(example in value for example in AWS_EXAMPLE_KEYS)


def _redacted_snippet(value: str) -> str:
    return redact(value[:120])


def _tracked_env_files(root: Path) -> list[str]:
    if not is_git_repo(root):
        return []
    result = run_command(["git", "ls-files"], cwd=root)
    if result.returncode != 0:
        return []
    tracked = []
    for line in result.stdout.splitlines():
        name = Path(line).name.lower()
        if name == ".env" or name.startswith(".env.") or name.endswith(".env"):
            tracked.append(line)
    return tracked


def _gitignore_gaps(root: Path) -> list[str]:
    ignore_path = root / ".gitignore"
    if not ignore_path.is_file():
        return [".env*", "*.pem", "credentials.json", "id_rsa"]
    text = ignore_path.read_text(encoding="utf-8", errors="replace").lower()
    expected = {
        ".env": [".env", "*.env"],
        "*.pem": ["*.pem", ".pem"],
        "id_rsa": ["id_rsa", "*_rsa"],
        "credentials": ["credentials", "credentials.json"],
    }
    gaps: list[str] = []
    for label, markers in expected.items():
        if not any(marker in text for marker in markers):
            gaps.append(label)
    return gaps


def _looks_high_entropy(text: str) -> bool:
    # Strip key names and quotes for entropy of the value side
    value = text
    if "=" in text:
        value = text.split("=", 1)[1]
    elif ":" in text:
        value = text.split(":", 1)[1]
    value = value.strip().strip("'\"").strip()
    if len(value) < 16:
        return False
    counts = Counter(value)
    length = len(value)
    entropy = -sum((c / length) * math.log2(c / length) for c in counts.values())
    return entropy >= 3.3


def _format_hits(hits: list[dict[str, str]]) -> str:
    parts = []
    for hit in hits:
        parts.append(f"{hit['kind']} at {hit['location']} ({hit['snippet']})")
    return "; ".join(parts)
