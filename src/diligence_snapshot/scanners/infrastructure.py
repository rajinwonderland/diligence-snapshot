"""Infrastructure-as-code and optional live AWS posture scanning."""

from __future__ import annotations

import re
from pathlib import Path

from diligence_snapshot.config import ScanConfig
from diligence_snapshot.models import Finding, Rating, Severity
from diligence_snapshot.scanners.base import ScanResult, Scanner
from diligence_snapshot.util import iter_files, plural, read_text_safe, run_command, run_json, which

OPEN_CIDR = re.compile(r"0\.0\.0\.0/0")
PUBLIC_ACL = re.compile(r"(?i)acl\s*=\s*\"public-read")
UNENCRYPTED_HINTS = (
    "encrypted = false",
    "encryption = false",
    "storage_encrypted = false",
)


class InfrastructureScanner(Scanner):
    name = "infrastructure"

    def scan(self, config: ScanConfig) -> ScanResult:
        root = config.repo_path.resolve()
        findings: list[Finding] = []
        notes: list[str] = []
        metrics: dict[str, object] = {}

        iac_files = _collect_iac_files(root)
        metrics["iac_file_count"] = len(iac_files)
        if iac_files:
            notes.append(f"Scanned {plural(len(iac_files), 'IaC/config file')}.")
            findings.extend(_scan_iac(root, iac_files))
        else:
            notes.append("No Terraform, CloudFormation, Kubernetes, or Dockerfile assets found.")
            findings.append(
                Finding(
                    area="Infrastructure and cost",
                    title="No infrastructure-as-code detected in repository",
                    evidence=(
                        "Scan found no .tf, CloudFormation/SAM templates, Kubernetes manifests, "
                        "or Dockerfiles under the repository root."
                    ),
                    impact=(
                        "Infrastructure posture cannot be verified from code. Diligence then "
                        "depends entirely on live cloud access and interviews."
                    ),
                    recommendation=(
                        "Provide IaC repositories or confirm infrastructure is managed in a "
                        "separate repo included in the data room."
                    ),
                    severity=Severity.MEDIUM,
                    rating_hint=Rating.YELLOW,
                    tags=["infra", "coverage"],
                )
            )

        if config.skip_aws:
            notes.append("AWS live scan skipped by flag.")
        elif which("aws"):
            aws_findings, aws_notes, aws_metrics = _scan_aws(config)
            findings.extend(aws_findings)
            notes.extend(aws_notes)
            metrics.update(aws_metrics)
        else:
            notes.append("AWS CLI not available. Live cloud posture checks skipped.")

        # Architecture signal: single-region mentions without multi-region
        if iac_files and _single_region_only(iac_files):
            findings.append(
                Finding(
                    area="Architecture and scalability",
                    title="Single-region deployment pattern in IaC",
                    evidence=(
                        "Infrastructure files reference a single primary region pattern "
                        "without an obvious multi-region or standby configuration."
                    ),
                    impact=(
                        "A regional outage would stop the service. Growth plans with "
                        "enterprise uptime terms may need a standby region covenant."
                    ),
                    recommendation=(
                        "Document RPO/RTO and schedule a warm standby region before "
                        "contracts that require it."
                    ),
                    severity=Severity.LOW,
                    rating_hint=Rating.YELLOW,
                    tags=["architecture", "region"],
                )
            )

        if not findings:
            findings.append(
                Finding(
                    area="Infrastructure and cost",
                    title="No high-severity infrastructure issues in scanned scope",
                    evidence=(
                        f"Reviewed {plural(len(iac_files), 'IaC file')} and optional AWS "
                        "account signals. No red posture findings were raised."
                    ),
                    impact="No immediate infrastructure blocker from automated scan.",
                    recommendation=(
                        "Continue reserved/spot capacity reviews against the growth plan."
                    ),
                    severity=Severity.LOW,
                    rating_hint=Rating.GREEN,
                    tags=["infra", "clean"],
                )
            )

        return ScanResult(self.name, findings, notes, metrics)


def _collect_iac_files(root: Path) -> list[Path]:
    files = iter_files(
        root,
        suffixes={".tf", ".yml", ".yaml", ".json", ".template"},
        names={"dockerfile", "dockerfile.dev", "dockerfile.prod", "chart.yaml"},
        max_files=800,
    )
    selected: list[Path] = []
    for path in files:
        name = path.name.lower()
        if path.suffix.lower() == ".tf":
            selected.append(path)
            continue
        if name.startswith("dockerfile"):
            selected.append(path)
            continue
        if name in {"chart.yaml"}:
            selected.append(path)
            continue
        text_head = read_text_safe(path, max_bytes=4000).lower()
        if any(
            marker in text_head
            for marker in (
                "awstemplateformatversion",
                "aws::",
                "kind:",
                "apiversion:",
                "resources:",
                "provider \"aws\"",
            )
        ):
            # Avoid treating every yaml as IaC: require stronger markers
            if path.suffix.lower() in {".yml", ".yaml", ".json", ".template"}:
                if any(
                    marker in text_head
                    for marker in (
                        "awstemplateformatversion",
                        "aws::",
                        "kind: deployment",
                        "kind: service",
                        "kind: ingress",
                        "kind: statefulset",
                        "kind: cronjob",
                        "kubernetes.io",
                    )
                ) or name.startswith("dockerfile"):
                    selected.append(path)
    # Dockerfiles already handled. Also catch Dockerfiles without suffix via names filter.
    return selected


def _scan_iac(root: Path, files: list[Path]) -> list[Finding]:
    findings: list[Finding] = []
    open_ingress: list[str] = []
    public_storage: list[str] = []
    encryption_gaps: list[str] = []
    dockerfile_issues: list[str] = []
    latest_tags: list[str] = []

    for path in files:
        rel = str(path.relative_to(root))
        text = read_text_safe(path)
        lowered = text.lower()
        name = path.name.lower()

        if OPEN_CIDR.search(text) and any(
            k in lowered for k in ("ingress", "cidr_blocks", "security_group", "0.0.0.0/0")
        ):
            open_ingress.append(rel)

        if PUBLIC_ACL.search(text) or "public-read-write" in lowered:
            public_storage.append(rel)

        if any(hint in lowered for hint in UNENCRYPTED_HINTS):
            encryption_gaps.append(rel)

        if name.startswith("dockerfile"):
            if re.search(r"(?im)^user\s+root\s*$", text) or not re.search(
                r"(?im)^user\s+", text
            ):
                if "scratch" not in lowered:
                    dockerfile_issues.append(f"{rel} runs as root or lacks USER")
            if re.search(r"(?i)from\s+\S+:latest", text):
                latest_tags.append(rel)

        if re.search(r"(?i)image:\s*\S+:latest", text):
            latest_tags.append(rel)

    if open_ingress:
        findings.append(
            Finding(
                area="Security and compliance",
                title="Security groups or ingress allow 0.0.0.0/0",
                evidence="Open CIDR references found in: " + ", ".join(open_ingress[:8]) + ".",
                impact=(
                    "Broad network exposure increases attack surface and often becomes a "
                    "SOC 2 and enterprise security questionnaire exception."
                ),
                recommendation=(
                    "Restrict ingress to known CIDRs or private connectivity and require "
                    "MFA-backed break-glass paths for admin access."
                ),
                severity=Severity.HIGH,
                rating_hint=Rating.RED,
                tags=["infra", "network"],
            )
        )

    if public_storage:
        findings.append(
            Finding(
                area="Security and compliance",
                title="Public object storage ACL signals in IaC",
                evidence="Public ACL markers found in: " + ", ".join(public_storage[:8]) + ".",
                impact="Public buckets risk data leakage and customer trust issues.",
                recommendation=(
                    "Block public ACLs account-wide and use controlled signed access instead."
                ),
                severity=Severity.HIGH,
                rating_hint=Rating.RED,
                tags=["infra", "storage"],
            )
        )

    if encryption_gaps:
        findings.append(
            Finding(
                area="Security and compliance",
                title="Encryption disabled in infrastructure definitions",
                evidence="Explicit false encryption flags in: "
                + ", ".join(encryption_gaps[:8])
                + ".",
                impact="Unencrypted data stores are a common pre-close remediation item.",
                recommendation="Enable encryption at rest for databases, disks, and buckets.",
                severity=Severity.MEDIUM,
                rating_hint=Rating.YELLOW,
                tags=["infra", "encryption"],
            )
        )

    if dockerfile_issues:
        findings.append(
            Finding(
                area="Security and compliance",
                title="Containers appear to run as root",
                evidence="; ".join(dockerfile_issues[:6]),
                impact="Root containers widen blast radius after a workload compromise.",
                recommendation="Set a non-root USER and drop unnecessary Linux capabilities.",
                severity=Severity.MEDIUM,
                rating_hint=Rating.YELLOW,
                tags=["infra", "containers"],
            )
        )

    if latest_tags:
        unique = sorted(set(latest_tags))
        findings.append(
            Finding(
                area="Infrastructure and cost",
                title="Mutable :latest image tags referenced",
                evidence=":latest tags found in: " + ", ".join(unique[:8]) + ".",
                impact=(
                    "Mutable tags weaken provenance and make incident reproduction harder."
                ),
                recommendation="Pin images by digest or immutable version tags in all environments.",
                severity=Severity.LOW,
                rating_hint=Rating.YELLOW,
                tags=["infra", "supply-chain"],
            )
        )

    # Cost posture hints
    cost_text = "\n".join(read_text_safe(p).lower() for p in files[:50])
    if "instance_type" in cost_text and "spot" not in cost_text and "reserved" not in cost_text:
        findings.append(
            Finding(
                area="Infrastructure and cost",
                title="No spot or reserved capacity patterns detected in IaC",
                evidence=(
                    "Instance definitions appear present without spot/flex or reserved "
                    "capacity references in sampled IaC."
                ),
                impact=(
                    "On-demand heavy batch or always-on API capacity can push cloud spend "
                    "as a share of revenue during growth."
                ),
                recommendation=(
                    "Move fault-tolerant batch work to spot with checkpointing and buy "
                    "reserved/savings-plan coverage for steady API load."
                ),
                severity=Severity.LOW,
                rating_hint=Rating.YELLOW,
                tags=["infra", "cost"],
            )
        )

    return findings


def _single_region_only(files: list[Path]) -> bool:
    regions = set()
    multi_markers = 0
    for path in files:
        text = read_text_safe(path)
        for match in re.finditer(r"(?i)region\s*=\s*\"([a-z0-9-]+)\"", text):
            regions.add(match.group(1))
        lowered = text.lower()
        if any(
            marker in lowered
            for marker in ("multi-region", "secondary_region", "failover", "globalaccelerator")
        ):
            multi_markers += 1
    return len(regions) == 1 and multi_markers == 0


def _aws_base_args(config: ScanConfig) -> list[str]:
    args = ["aws", "--output", "json"]
    if config.aws_profile:
        args.extend(["--profile", config.aws_profile])
    if config.aws_region:
        args.extend(["--region", config.aws_region])
    return args


def _scan_aws(config: ScanConfig) -> tuple[list[Finding], list[str], dict[str, object]]:
    findings: list[Finding] = []
    notes: list[str] = []
    metrics: dict[str, object] = {}
    base = _aws_base_args(config)

    identity = run_json(base + ["sts", "get-caller-identity"], timeout=30)
    if identity is None:
        notes.append(
            "AWS CLI present but caller identity failed. Live posture checks skipped."
        )
        return findings, notes, metrics

    account = str(identity.get("Account", "unknown"))
    metrics["aws_account"] = account
    notes.append(f"AWS caller identity resolved for account {account}.")

    # Root MFA
    summary = run_json(base + ["iam", "get-account-summary"], timeout=45)
    if isinstance(summary, dict):
        map_data = summary.get("SummaryMap") or {}
        root_mfa = int(map_data.get("AccountMFAEnabled", 0))
        metrics["root_mfa"] = bool(root_mfa)
        if root_mfa != 1:
            findings.append(
                Finding(
                    area="Security and compliance",
                    title="AWS root account MFA is not enabled",
                    evidence="iam get-account-summary reports AccountMFAEnabled=0.",
                    impact="Root account takeover would be catastrophic for the estate.",
                    recommendation="Enable hardware MFA on root and remove root access keys.",
                    severity=Severity.HIGH,
                    rating_hint=Rating.RED,
                    tags=["aws", "iam"],
                )
            )

    # Long-lived access keys
    users = run_json(base + ["iam", "list-users"], timeout=45)
    stale_keys: list[str] = []
    users_without_mfa: list[str] = []
    if isinstance(users, dict):
        for user in users.get("Users") or []:
            user_name = user.get("UserName")
            if not user_name:
                continue
            mfa = run_json(
                base + ["iam", "list-mfa-devices", "--user-name", str(user_name)],
                timeout=30,
            )
            devices = (mfa or {}).get("MFADevices") if isinstance(mfa, dict) else None
            if isinstance(devices, list) and len(devices) == 0:
                users_without_mfa.append(str(user_name))

            keys = run_json(
                base + ["iam", "list-access-keys", "--user-name", str(user_name)],
                timeout=30,
            )
            if not isinstance(keys, dict):
                continue
            for key in keys.get("AccessKeyMetadata") or []:
                if key.get("Status") != "Active":
                    continue
                key_id = str(key.get("AccessKeyId", ""))
                created = str(key.get("CreateDate", ""))
                # Age via access key last used when available
                last = run_json(
                    base
                    + [
                        "iam",
                        "get-access-key-last-used",
                        "--access-key-id",
                        key_id,
                    ],
                    timeout=30,
                )
                age_days = _key_age_days(created, last)
                if age_days is not None and age_days >= 90:
                    stale_keys.append(f"{user_name}:{key_id[:8]}... ({age_days}d)")

    metrics["stale_access_keys"] = len(stale_keys)
    metrics["users_without_mfa"] = len(users_without_mfa)

    if stale_keys:
        findings.append(
            Finding(
                area="Security and compliance",
                title="Long-lived IAM access keys still active",
                evidence=(
                    f"Found {plural(len(stale_keys), 'active access key')} older than 90 days. "
                    f"Examples: {', '.join(stale_keys[:5])}."
                ),
                impact=(
                    "Long-lived keys are a recurring diligence and SOC 2 finding and "
                    "expand credential leak blast radius."
                ),
                recommendation=(
                    "Retire standing keys in favor of SSO/IAM roles and short-lived credentials."
                ),
                severity=Severity.HIGH,
                rating_hint=Rating.RED,
                tags=["aws", "iam", "keys"],
            )
        )

    if users_without_mfa:
        findings.append(
            Finding(
                area="Security and compliance",
                title="IAM users without MFA",
                evidence=(
                    f"{plural(len(users_without_mfa), 'IAM user')} lack MFA devices. "
                    f"Examples: {', '.join(users_without_mfa[:5])}."
                ),
                impact="Password-only console users weaken production access control.",
                recommendation="Enforce MFA and prefer SSO groups over long-lived IAM users.",
                severity=Severity.MEDIUM,
                rating_hint=Rating.YELLOW,
                tags=["aws", "iam", "mfa"],
            )
        )

    # S3 public access block at account level
    public_block = run_json(
        base + ["s3control", "get-public-access-block", "--account-id", account],
        timeout=30,
    )
    if public_block is None:
        # Fall back note. Many accounts still have per-bucket config only.
        notes.append("Account-level S3 public access block could not be read.")
    elif isinstance(public_block, dict):
        cfg = public_block.get("PublicAccessBlockConfiguration") or {}
        if not all(
            bool(cfg.get(flag))
            for flag in (
                "BlockPublicAcls",
                "IgnorePublicAcls",
                "BlockPublicPolicy",
                "RestrictPublicBuckets",
            )
        ):
            findings.append(
                Finding(
                    area="Security and compliance",
                    title="Account-level S3 public access block is incomplete",
                    evidence=f"PublicAccessBlockConfiguration={cfg}",
                    impact="Misconfigured bucket policies can expose customer data.",
                    recommendation="Enable all four account-level S3 public access block settings.",
                    severity=Severity.MEDIUM,
                    rating_hint=Rating.YELLOW,
                    tags=["aws", "s3"],
                )
            )

    # RDS public instances
    rds = run_json(base + ["rds", "describe-db-instances"], timeout=45)
    public_dbs: list[str] = []
    unencrypted_dbs: list[str] = []
    if isinstance(rds, dict):
        for db in rds.get("DBInstances") or []:
            db_id = str(db.get("DBInstanceIdentifier", "unknown"))
            if db.get("PubliclyAccessible") is True:
                public_dbs.append(db_id)
            if db.get("StorageEncrypted") is False:
                unencrypted_dbs.append(db_id)
    if public_dbs:
        findings.append(
            Finding(
                area="Security and compliance",
                title="Publicly accessible RDS instances",
                evidence="PubliclyAccessible=true for: " + ", ".join(public_dbs[:8]) + ".",
                impact="Public databases are high-severity exposure in security diligence.",
                recommendation=(
                    "Place databases in private subnets and require VPN/bastion with MFA."
                ),
                severity=Severity.HIGH,
                rating_hint=Rating.RED,
                tags=["aws", "rds"],
            )
        )
    if unencrypted_dbs:
        findings.append(
            Finding(
                area="Security and compliance",
                title="Unencrypted RDS storage",
                evidence="StorageEncrypted=false for: " + ", ".join(unencrypted_dbs[:8]) + ".",
                impact="Unencrypted data stores commonly appear as yellow/red diligence items.",
                recommendation="Enable storage encryption and plan migration for existing instances.",
                severity=Severity.MEDIUM,
                rating_hint=Rating.YELLOW,
                tags=["aws", "rds", "encryption"],
            )
        )

    # Region concentration for EC2
    region = config.aws_region
    if not region:
        # Discover default region from config
        probe = run_command(base + ["configure", "get", "region"], timeout=15)
        region = probe.stdout.strip() if probe.returncode == 0 else ""
    if region:
        metrics["aws_region"] = region
        notes.append(f"Live AWS checks used region {region}.")

    return findings, notes, metrics


def _key_age_days(created: str, last_used_payload: object) -> int | None:
    from datetime import datetime, timezone

    def parse(value: str) -> datetime | None:
        if not value:
            return None
        try:
            # AWS CLI JSON typically uses ISO timestamps
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None

    created_dt = parse(created)
    if created_dt is None:
        return None
    now = datetime.now(timezone.utc)
    if created_dt.tzinfo is None:
        created_dt = created_dt.replace(tzinfo=timezone.utc)
    return max(0, (now - created_dt).days)
