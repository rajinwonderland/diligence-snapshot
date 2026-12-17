#!/usr/bin/env python3
"""Generate a synthetic risky repo for local demos.

The demo is created on demand so fake secrets never need to live in git history,
and so GitHub clones are not blocked by an empty submodule pointer.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )


def generate(dest: Path, *, force: bool = False) -> Path:
    if dest.exists():
        if not force:
            raise FileExistsError(
                f"{dest} already exists. Pass --force to replace it."
            )
        shutil.rmtree(dest)

    dest.mkdir(parents=True)
    _git(dest, "init")
    _git(dest, "config", "user.email", "owner@example.com")
    _git(dest, "config", "user.name", "Dominant Owner")

    # Assemble fixture secrets at runtime so this script file does not embed
    # live-looking credential strings for self-scans of the tool repo.
    aws_key_tree = "AKIA" + "TESTKEYNOTREAL01"
    aws_key_history = "AKIA" + "TESTKEYNOTREAL02"
    app_secret = "abcdefghijklmnopqrstuvwxyz012345"

    (dest / "package.json").write_text(
        '{\n  "name": "demo-target",\n  "version": "1.0.0",\n'
        '  "license": "AGPL-3.0",\n'
        '  "dependencies": {\n    "leftpad": "*"\n  }\n}\n',
        encoding="utf-8",
    )
    (dest / "requirements.txt").write_text("flask\nrequests>=2.0\n", encoding="utf-8")
    (dest / ".env").write_text(
        "API_KEY=supersecretvalue123456\n"
        f"AWS_ACCESS_KEY_ID={aws_key_tree}\n",
        encoding="utf-8",
    )
    (dest / "infra").mkdir()
    (dest / "infra" / "main.tf").write_text(
        'provider "aws" {\n  region = "us-east-1"\n}\n\n'
        'resource "aws_security_group_rule" "open" {\n'
        '  type = "ingress"\n'
        '  cidr_blocks = ["0.0.0.0/0"]\n'
        "}\n\n"
        'resource "aws_db_instance" "db" {\n'
        "  publicly_accessible = true\n"
        "  storage_encrypted = false\n"
        '  instance_type = "db.t3.medium"\n'
        "}\n",
        encoding="utf-8",
    )
    (dest / "Dockerfile").write_text(
        "FROM python:latest\nCOPY . /app\nCMD [\"python\", \"app.py\"]\n",
        encoding="utf-8",
    )
    (dest / "app.py").write_text(
        f'SECRET_KEY = "{app_secret}"\nprint(SECRET_KEY)\n',
        encoding="utf-8",
    )
    (dest / "README.md").write_text(
        "# demo-target\n\n"
        "Synthetic risky repository generated for diligence-snapshot demos.\n"
        "Values here are intentional fakes. Do not treat them as real credentials.\n",
        encoding="utf-8",
    )

    _git(dest, "add", ".")
    _git(dest, "commit", "-m", "add risky baseline")

    leaked = dest / "old_secret.txt"
    leaked.write_text(f"aws_key={aws_key_history}\n", encoding="utf-8")
    _git(dest, "add", "old_secret.txt")
    _git(dest, "commit", "-m", "accidentally add key")
    leaked.unlink()
    _git(dest, "add", "-A")
    _git(dest, "commit", "-m", "remove key from tree")

    for i in range(8):
        note = dest / f"note_{i}.txt"
        note.write_text(f"note {i}\n", encoding="utf-8")
        _git(dest, "add", note.name)
        _git(dest, "commit", "-m", f"note {i}")

    return dest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate examples/demo-target for local diligence-snapshot demos."
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("examples/demo-target"),
        help="Destination directory (default: examples/demo-target)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Replace the destination if it already exists",
    )
    args = parser.parse_args(argv)

    try:
        path = generate(args.out.resolve(), force=args.force)
    except (OSError, subprocess.CalledProcessError, FileExistsError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(f"Generated demo target at {path}")
    print(
        "Scan it with:\n"
        f"  diligence-snapshot {path} --config examples/deal-context.json "
        "--format both --skip-aws --skip-gh --output-dir examples/sample-output"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
