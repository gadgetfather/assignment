"""IAM users with a console password but no MFA device."""
from __future__ import annotations

from botocore.exceptions import ClientError

from ..models import CheckResult, Finding

CHECK_ID = "iam_user_no_mfa"
TITLE = "IAM users without MFA"
SCOPE = "global"


def _has_console_password(iam, user: str) -> bool:
    try:
        iam.get_login_profile(UserName=user)
        return True
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchEntity":
            return False
        raise


def run(session, account_id: str, region: str, result: CheckResult) -> None:
    iam = session.client("iam", region_name=region)
    for page in iam.get_paginator("list_users").paginate():
        for u in page["Users"]:
            name = u["UserName"]
            result.resources_scanned += 1
            try:
                mfa = iam.list_mfa_devices(UserName=name)["MFADevices"]
                if mfa:
                    continue
                console = _has_console_password(iam, name)
            except ClientError as e:
                result.errors.append(f"{name}: {e.response['Error']['Code']}")
                continue
            result.findings.append(Finding(
                resource=u["Arn"], region="global",
                detail={"user": name, "console_access": console,
                        "note": None if console else "no console password; API keys only"},
            ))
