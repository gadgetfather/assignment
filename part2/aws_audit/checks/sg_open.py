"""Security groups with inbound rules open to the world (0.0.0.0/0 or ::/0)."""
from __future__ import annotations

from ..models import CheckResult, Finding

CHECK_ID = "sg_open_ingress"
TITLE = "Security groups open to 0.0.0.0/0 inbound"
SCOPE = "regional"


def _open_rules(sg: dict) -> list[dict]:
    hits = []
    for perm in sg.get("IpPermissions", []):
        cidrs = [r["CidrIp"] for r in perm.get("IpRanges", []) if r.get("CidrIp") == "0.0.0.0/0"]
        cidrs += [r["CidrIpv6"] for r in perm.get("Ipv6Ranges", []) if r.get("CidrIpv6") == "::/0"]
        if not cidrs:
            continue
        proto = perm.get("IpProtocol", "-1")
        ports = "all" if proto == "-1" else f"{perm.get('FromPort')}-{perm.get('ToPort')}"
        hits.append({"protocol": "all" if proto == "-1" else proto, "ports": ports, "cidrs": cidrs})
    return hits


def run(session, account_id: str, region: str, result: CheckResult) -> None:
    ec2 = session.client("ec2", region_name=region)
    for page in ec2.get_paginator("describe_security_groups").paginate():
        for sg in page["SecurityGroups"]:
            result.resources_scanned += 1
            rules = _open_rules(sg)
            if not rules:
                continue
            result.findings.append(Finding(
                resource=f"arn:aws:ec2:{region}:{account_id}:security-group/{sg['GroupId']}",
                region=region,
                detail={"group_id": sg["GroupId"], "group_name": sg.get("GroupName"),
                        "vpc_id": sg.get("VpcId"), "open_rules": rules},
            ))
