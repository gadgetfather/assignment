"""EBS volumes without encryption."""
from __future__ import annotations

from ..models import CheckResult, Finding

CHECK_ID = "ebs_unencrypted"
TITLE = "EBS volumes not encrypted"
SCOPE = "regional"


def run(session, account_id: str, region: str, result: CheckResult) -> None:
    ec2 = session.client("ec2", region_name=region)
    for page in ec2.get_paginator("describe_volumes").paginate():
        for v in page["Volumes"]:
            result.resources_scanned += 1
            if v.get("Encrypted"):
                continue
            attached = [a["InstanceId"] for a in v.get("Attachments", [])]
            result.findings.append(Finding(
                resource=f"arn:aws:ec2:{region}:{account_id}:volume/{v['VolumeId']}",
                region=region,
                detail={"volume_id": v["VolumeId"], "size_gib": v.get("Size"),
                        "state": v.get("State"), "attached_to": attached},
            ))
