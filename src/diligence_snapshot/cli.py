"""Command-line entrypoint for diligence-snapshot."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from diligence_snapshot import __version__
from diligence_snapshot.config import SUPPORTED_ENVS, ScanConfig, load_deal_context
from diligence_snapshot.diligence import build_report
from diligence_snapshot.models import Rating
from diligence_snapshot.renderers import render_json, render_markdown
from diligence_snapshot.scanners import (
    CIHealthScanner,
    DependencyScanner,
    InfrastructureScanner,
    SecretsScanner,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="diligence-snapshot",
        description=(
            "Scan a repository and optional cloud account, then write a first-pass "
            "technical diligence report."
        ),
    )
    parser.add_argument(
        "repo_path",
        nargs="?",
        default=".",
        help="Path to the repository to scan (default: current directory)",
    )
    parser.add_argument(
        "--env",
        choices=SUPPORTED_ENVS,
        default="dev",
        help="Runtime environment: dev, test, or prod (default: dev)",
    )
    parser.add_argument(
        "--config",
        type=Path,
        help="Optional deal-context JSON or TOML file",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("diligence-out"),
        help="Directory for report output (default: diligence-out)",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json", "both"),
        default="markdown",
        dest="output_format",
        help="Report format (default: markdown)",
    )
    parser.add_argument(
        "--aws-profile",
        help="AWS named profile for live read-only posture checks",
    )
    parser.add_argument(
        "--aws-region",
        help="AWS region for live checks",
    )
    parser.add_argument(
        "--skip-aws",
        action="store_true",
        help="Skip live AWS posture checks",
    )
    parser.add_argument(
        "--skip-gh",
        action="store_true",
        help="Skip live GitHub Actions queries via gh",
    )
    parser.add_argument(
        "--max-commits",
        type=int,
        default=500,
        help="Max commits to scan for secrets (default: 500)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 2 when any scorecard area is Red",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        deal = load_deal_context(args.config)
        config = ScanConfig(
            env=args.env,
            repo_path=Path(args.repo_path).expanduser().resolve(),
            output_dir=Path(args.output_dir).expanduser().resolve(),
            output_format=args.output_format,
            aws_profile=args.aws_profile,
            aws_region=args.aws_region,
            skip_aws=args.skip_aws,
            skip_gh=args.skip_gh,
            max_commits=args.max_commits,
            strict=args.strict,
            deal=deal,
        )
        config.validate()
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    scanners = [
        DependencyScanner(),
        SecretsScanner(),
        CIHealthScanner(),
        InfrastructureScanner(),
    ]

    results = []
    for scanner in scanners:
        print(f"Running {scanner.name} scanner...", file=sys.stderr)
        results.append(scanner.scan(config))

    report = build_report(config, results)
    config.output_dir.mkdir(parents=True, exist_ok=True)

    written: list[Path] = []
    if config.output_format in {"markdown", "both"}:
        md_path = config.output_dir / "diligence-report.md"
        md_path.write_text(render_markdown(report), encoding="utf-8")
        written.append(md_path)
    if config.output_format in {"json", "both"}:
        json_path = config.output_dir / "diligence-report.json"
        json_path.write_text(render_json(report), encoding="utf-8")
        written.append(json_path)

    counts = report.assessed_rating_counts()
    not_assessed = report.rating_counts().get("Not assessed", 0)
    print(
        f"Report written for {report.target_name}: "
        f"{counts.get('Red', 0)} red, {counts.get('Yellow', 0)} yellow, "
        f"{counts.get('Green', 0)} green assessed "
        f"({not_assessed} not assessed).",
        file=sys.stderr,
    )
    for path in written:
        print(str(path))

    if config.strict and any(entry.rating == Rating.RED for entry in report.scorecard):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
