# diligence-snapshot

First-pass technical due diligence scanner for a repository and optional cloud account.

It inspects dependencies and licenses, secrets in git history, CI and team process signals, and infrastructure posture, then writes a report in the same shape as a sample technical diligence memo: engagement summary, deal questions, scorecard, findings, deal-term risks, and a 100-day plan.

This is the automation layer of diligence, not a substitute for interviews, counsel, or a full engagement.

## What it scans

| Area | Sources |
| --- | --- |
| Dependencies and licenses | package manifests and lockfiles (Python, Node, Go, Rust, and related), root LICENSE, restrictive license markers |
| Secrets | Working tree and recent git history for credential patterns, tracked `.env` files, `.gitignore` gaps |
| CI and process | GitHub Actions / GitLab CI / other CI configs, tests, CODEOWNERS, Dependabot/Renovate, contributor concentration, optional live `gh` workflow health |
| Infrastructure | Terraform, CloudFormation/SAM, Kubernetes manifests, Dockerfiles, optional read-only AWS IAM/S3/RDS posture |

## Install

```bash
cd diligence-snapshot
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Usage

```bash
# Scan the current repo, Markdown report only
diligence-snapshot .

# Scan another repo with deal context and both formats
diligence-snapshot /path/to/target \
  --config examples/deal-context.json \
  --format both \
  --output-dir diligence-out

# Include live AWS checks (read-only) and fail on Red scorecard areas
diligence-snapshot /path/to/target \
  --aws-profile diligence-readonly \
  --aws-region us-east-1 \
  --strict

# Skip live cloud / GitHub queries
diligence-snapshot /path/to/target --skip-aws --skip-gh
```

Also supported:

```bash
python -m diligence_snapshot /path/to/target --env dev
```

Environments: `dev`, `test`, `prod`. Behavior is the same for scanning. Use `test` in automated suites. The tool does not inject stub cloud or repo data in `dev` or `prod`.

## Output

Reports land in `--output-dir` (default `diligence-out`):

- `diligence-report.md`
- `diligence-report.json` when `--format json` or `both`

Exit codes:

- `0` success
- `1` usage or configuration error
- `2` `--strict` mode and at least one Red scorecard area

## Deal context

Optional JSON or TOML fills the engagement header and deal questions. See `examples/deal-context.json`.

Remediation dollar figures appear only when you pass `--config`. Without deal context, the report still rates assessed findings but withholds cost bands.

Areas this tool cannot scan (data pipelines, models, billing) are marked **Not assessed**. They are excluded from the Red/Yellow/Green score and from any cost estimate.

## Tests

```bash
pytest
```

## Example report

Generate a synthetic risky repo locally, then scan it. The demo folder is not committed, so clones stay reproducible without submodule pointers or fake secrets in history.

```bash
python scripts/generate_demo_target.py --force

diligence-snapshot examples/demo-target \
  --config examples/deal-context.json \
  --format both \
  --skip-aws \
  --skip-gh \
  --output-dir examples/sample-output
```

## Limitations

- Pattern-based license and secret findings need human confirmation.
- Cost bands are heuristics for deal framing, not quotes, and only appear with `--config`.
- Live AWS and GitHub checks need local CLI auth (`aws`, `gh`) and are skipped cleanly when unavailable.
- Data licensing contracts, model reproducibility, and billing accuracy are Not assessed here and still need the data room.
