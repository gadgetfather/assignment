"""Resolve which AWS accounts to scan and build a boto3 session for each.

accounts.yaml (optional):
  regions: [us-east-1, eu-west-1]          # default regions for regional checks; omit or "auto" to discover
  accounts:
    - name: prod
      profile: prod-readonly               # named profile, or
    - name: staging
      role_arn: arn:aws:iam::222222222222:role/SecurityAudit   # assumed from the default credentials
      regions: [us-east-1]                 # per-account override
    - name: sandbox                        # neither: use ambient credentials (env / instance role)

With no config file, the ambient credentials are used as a single account.
Regions default to *all enabled regions* of the account (ec2:DescribeRegions), so nothing is silently skipped;
the regions actually scanned are recorded in the report.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import boto3
import yaml
from botocore.config import Config

BOOTSTRAP_REGION = "us-east-1"   # used for STS / global services and for region discovery


@dataclass
class AccountSpec:
    name: str
    profile: str | None = None
    role_arn: str | None = None
    regions: list[str] | None = None   # None => discover


def _regions_value(v) -> list[str] | None:
    if v in (None, "auto", "all"):
        return None
    return list(v)


def load_accounts(path: str | Path | None, cli_regions: list[str] | None) -> list[AccountSpec]:
    if not path or not Path(path).exists():
        return [AccountSpec(name="default", regions=cli_regions)]
    cfg = yaml.safe_load(Path(path).read_text()) or {}
    default_regions = cli_regions or _regions_value(cfg.get("regions"))
    specs = []
    for a in cfg.get("accounts", []):
        specs.append(AccountSpec(
            name=a["name"], profile=a.get("profile"), role_arn=a.get("role_arn"),
            regions=cli_regions or _regions_value(a.get("regions")) or default_regions,
        ))
    return specs or [AccountSpec(name="default", regions=default_regions)]


def build_session(spec: AccountSpec, endpoint_url: str | None = None) -> tuple[boto3.Session, str]:
    """Return (session, account_id). Raises on auth failure — the runner records it as an account-level error."""
    base = boto3.Session(profile_name=spec.profile) if spec.profile else boto3.Session()
    if spec.role_arn:
        sts = base.client("sts", endpoint_url=endpoint_url, region_name=BOOTSTRAP_REGION)
        creds = sts.assume_role(RoleArn=spec.role_arn, RoleSessionName="aws-audit")["Credentials"]
        session = boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name=BOOTSTRAP_REGION,
        )
    else:
        session = base
    account_id = session.client("sts", endpoint_url=endpoint_url,
                                region_name=BOOTSTRAP_REGION).get_caller_identity()["Account"]
    return session, account_id


def discover_regions(session) -> list[str]:
    """All regions enabled for this account (opt-in regions that are not enabled are excluded by AWS)."""
    ec2 = session.client("ec2", region_name=BOOTSTRAP_REGION)
    return sorted(r["RegionName"] for r in ec2.describe_regions()["Regions"])


class EndpointSession:
    """Thin wrapper so checks call session.client(...) without knowing about a mock endpoint."""

    def __init__(self, session: boto3.Session, endpoint_url: str | None):
        self._s = session
        self._endpoint = endpoint_url
        self._cfg = Config(retries={"max_attempts": 5, "mode": "standard"})

    def client(self, service: str, **kw):
        return self._s.client(service, endpoint_url=self._endpoint, config=self._cfg, **kw)
