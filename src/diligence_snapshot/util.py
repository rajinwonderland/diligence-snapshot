"""Shared helpers for subprocesses, path walking, and redaction."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Iterable, Sequence

SKIP_DIR_NAMES = {
    ".git",
    ".hg",
    ".svn",
    ".tox",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    "target",
    "vendor",
    ".terraform",
    "diligence-out",
    "sample-output",
}


def which(binary: str) -> str | None:
    return shutil.which(binary)


def run_command(
    args: Sequence[str],
    *,
    cwd: Path | None = None,
    timeout: int = 60,
    check: bool = False,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(args),
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=check,
    )


def run_json(
    args: Sequence[str],
    *,
    cwd: Path | None = None,
    timeout: int = 60,
) -> Any | None:
    result = run_command(args, cwd=cwd, timeout=timeout)
    if result.returncode != 0:
        return None
    text = result.stdout.strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def is_git_repo(path: Path) -> bool:
    result = run_command(["git", "rev-parse", "--is-inside-work-tree"], cwd=path)
    return result.returncode == 0 and result.stdout.strip() == "true"


def iter_files(
    root: Path,
    *,
    suffixes: Iterable[str] | None = None,
    names: Iterable[str] | None = None,
    max_files: int = 5000,
) -> list[Path]:
    suffix_set = {s.lower() for s in suffixes} if suffixes else None
    name_set = {n.lower() for n in names} if names else None
    found: list[Path] = []

    for path in root.rglob("*"):
        if len(found) >= max_files:
            break
        if not path.is_file():
            continue
        if any(part in SKIP_DIR_NAMES for part in path.parts):
            continue
        # Nested synthetic demos are skipped unless the scan root is the demo itself.
        try:
            rel_parts = path.relative_to(root).parts
        except ValueError:
            rel_parts = path.parts
        if "demo-target" in rel_parts and root.name != "demo-target":
            continue
        if suffix_set is not None and path.suffix.lower() not in suffix_set:
            if name_set is None or path.name.lower() not in name_set:
                continue
        elif name_set is not None and path.name.lower() not in name_set:
            if suffix_set is None:
                continue
        found.append(path)
    return found


def read_text_safe(path: Path, *, max_bytes: int = 2_000_000) -> str:
    try:
        if path.stat().st_size > max_bytes:
            return path.read_text(encoding="utf-8", errors="replace")[:max_bytes]
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


_REDACT_PATTERNS = [
    (re.compile(r"(AKIA[0-9A-Z]{16})"), "AKIA****************"),
    (re.compile(r"(?i)(ghp_[A-Za-z0-9]{20,})"), "ghp_***REDACTED***"),
    (re.compile(r"(?i)(github_pat_[A-Za-z0-9_]{20,})"), "github_pat_***REDACTED***"),
    (re.compile(r"(?i)(xox[baprs]-[A-Za-z0-9-]{10,})"), "xox*-***REDACTED***"),
    (re.compile(r"(?i)(sk_live_[A-Za-z0-9]{10,})"), "sk_live_***REDACTED***"),
    (re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"), r"\1 ***REDACTED***"),
    # Mask values after secret-like keys, including prefixed names
    # (DB_PASSWORD=..., MYSQL_SECRET_KEY: "...", password: hunter2).
    (
        re.compile(
            r"(?i)\b("
            r"(?:[A-Za-z_][A-Za-z0-9_]*_)?"
            r"(?:password|passwd|pwd|"
            r"secret[_-]?key|api[_-]?key|access[_-]?key|private[_-]?key|"
            r"access[_-]?token|auth[_-]?token|refresh[_-]?token|client[_-]?secret|"
            r"token|secret)"
            r")\b(\s*[:=]\s*)(['\"]?)([^\s'\"#,;]+|(?:[^'\"\\]|\\.)*)(['\"]?)"
        ),
        r"\1\2\3***REDACTED***\5",
    ),
    # Database URLs with embedded credentials.
    (
        re.compile(
            r"(?i)\b((?:postgres|mysql|mongodb|redis)(?:\+[^:/\s]+)?://[^:\s/]+:)([^@\s/]+)(@)"
        ),
        r"\1***REDACTED***\3",
    ),
]


def redact(text: str) -> str:
    """Mask credential material so reports never echo secret values."""
    out = text
    for pattern, replacement in _REDACT_PATTERNS:
        out = pattern.sub(replacement, out)
    return out


def display_repo_path(path: Path, *, start: Path | None = None) -> str:
    """Return a cwd-relative path for reports. Never leak absolute home paths."""
    resolved = path.expanduser().resolve()
    base = (start or Path.cwd()).resolve()
    try:
        rel = resolved.relative_to(base)
        text = str(rel)
        return "." if text == "." else text
    except ValueError:
        return resolved.name


def plural(count: int, singular: str, plural_form: str | None = None) -> str:
    if count == 1:
        return f"{count} {singular}"
    if plural_form:
        return f"{count} {plural_form}"
    if singular.endswith("ch") or singular.endswith("sh") or singular.endswith("x"):
        return f"{count} {singular}es"
    if singular.endswith("y") and singular[-2:] not in {"ay", "ey", "oy", "uy"}:
        return f"{count} {singular[:-1]}ies"
    if singular.endswith(("s", "z")):
        return f"{count} {singular}es"
    return f"{count} {singular}s"
