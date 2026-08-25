"""S3 buckets that are publicly readable.

Evaluation order mirrors how AWS resolves access:
  1. Effective Block Public Access = account-level settings OR bucket-level settings (most restrictive wins).
  2. ACL: public grants count only if IgnorePublicAcls is off.
  3. Policy: ask AWS (GetBucketPolicyStatus, same engine as Access Analyzer). If that API is unavailable
     (older endpoints, mocks, missing permission) fall back to a conservative local parser that treats a
     `Principal: *` read statement as public unless its Condition is one that provably restricts the caller.
     Policy-based access counts only if RestrictPublicBuckets is off.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import json

from botocore.exceptions import ClientError

from ..models import CheckResult, Finding

CHECK_ID = "s3_public_read"
TITLE = "S3 buckets publicly readable"
SCOPE = "global"

PUBLIC_GRANTEES = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}
# Canonical actions that let a caller read data or list the bucket. Policy actions are matched against
# these with IAM wildcard semantics (case-insensitive, '*' and '?'), so "s3:Get*", "s3:GetObject*", "*" all match.
READ_ACTIONS = ("s3:GetObject", "s3:GetObjectVersion", "s3:ListBucket")
# Condition keys that can narrow *who* calls. Whether they actually do depends on the value (see _condition_restricts_caller).
CALLER_CONDITION_KEYS = {
    "aws:sourceip", "aws:sourcevpc", "aws:sourcevpce", "aws:principalorgid", "aws:principalorgpaths",
    "aws:principalaccount", "aws:principalarn", "aws:sourceaccount", "aws:sourcearn", "aws:userid",
    "aws:sourceowner", "s3:dataaccesspointaccount", "s3:accesspointnetworkorigin",
}
BPA_KEYS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
NO_BPA = {k: False for k in BPA_KEYS}


def _account_bpa(session, account_id: str, region: str, result: CheckResult) -> dict:
    try:
        cfg = session.client("s3control", region_name=region).get_public_access_block(AccountId=account_id)
        return cfg["PublicAccessBlockConfiguration"]
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code != "NoSuchPublicAccessBlockConfiguration":
            result.errors.append(f"account-level BlockPublicAccess unreadable ({code}); assuming none")
        return dict(NO_BPA)


def _bucket_bpa(s3, bucket: str) -> dict:
    try:
        return s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
            return dict(NO_BPA)
        raise


def _acl_public(s3, bucket: str) -> list[str]:
    grants = s3.get_bucket_acl(Bucket=bucket)["Grants"]
    return [
        f"acl:{g['Permission']}:{g['Grantee']['URI'].rsplit('/', 1)[-1]}"
        for g in grants
        if g["Grantee"].get("URI") in PUBLIC_GRANTEES and g["Permission"] in ("READ", "FULL_CONTROL")
    ]


def _value_is_broad(v: str) -> bool:
    """A condition value that matches (effectively) everyone.

    Non-IP values: only a bare '*'. IP values follow S3's own public-policy rules: an IPv4 range broader than
    /8 or an IPv6 range broader than /32 is public, except RFC 1918 private ranges (10/8, 172.16/12, 192.168/16),
    which S3 treats as non-public regardless of width. Unparseable values are treated as restrictive.
    """
    v = v.strip()
    if v == "*":
        return True
    try:
        net = ipaddress.ip_network(v, strict=False)
    except ValueError:
        return False
    if net.version == 4:
        private = [ipaddress.ip_network(p) for p in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
        if any(net.subnet_of(p) for p in private):
            return False
        return net.prefixlen < 8 or net.prefixlen == 0
    return net.prefixlen < 32


def _condition_restricts_caller(condition: dict) -> bool:
    """True only if some condition genuinely narrows the caller.

    Negated/loose operators (NotIpAddress, StringNotEquals, Null, Bool, ...IfExists) can't narrow to a
    caller set, and a caller key with an all-matching value (aws:SourceIp 0.0.0.0/0, '*') doesn't either.
    """
    for op, kv in condition.items():
        op_l = op.lower()
        if op_l.startswith(("stringnot", "arnnot", "notipaddress", "null", "bool", "numeric", "date")) \
                or op_l.endswith("ifexists"):
            continue
        for key, values in kv.items():
            if key.lower() not in CALLER_CONDITION_KEYS:
                continue
            values = [values] if isinstance(values, str) else list(values)
            if values and not any(_value_is_broad(str(v)) for v in values):   # values are OR-ed
                return True
    return False


def _as_list(v) -> list:
    """IAM lets most elements be a scalar or a list; Statement may be one object or an array."""
    if v is None:
        return []
    return list(v) if isinstance(v, list) else [v]


def _principal_is_anonymous(principal) -> bool:
    """'*' or {"AWS": "*"} or an AWS principal list containing '*' (list entries are OR-ed)."""
    if principal == "*":
        return True
    if isinstance(principal, dict):
        return "*" in _as_list(principal.get("AWS"))
    return False


def _action_matches(pattern: str, action: str) -> bool:
    return fnmatch.fnmatchcase(action.lower(), pattern.lower())


def _grants_read(statement: dict) -> bool:
    """Does the statement's Action / NotAction cover at least one read action?"""
    if "NotAction" in statement:          # everything except the listed patterns
        excluded = _as_list(statement["NotAction"])
        return any(not any(_action_matches(p, canon) for p in excluded) for canon in READ_ACTIONS)
    actions = _as_list(statement.get("Action"))
    return any(_action_matches(p, canon) for p in actions for canon in READ_ACTIONS)


def policy_public_statements(policy: dict) -> list[str]:
    """Sids of statements that grant anonymous *read*, evaluated statement by statement."""
    hits = []
    for st in _as_list(policy.get("Statement")):
        if st.get("Effect") != "Allow" or not _principal_is_anonymous(st.get("Principal")):
            continue
        if st.get("Condition") and _condition_restricts_caller(st["Condition"]):
            continue
        if _grants_read(st):
            hits.append(st.get("Sid", "<no-sid>"))
    return hits


def _load_policy(s3, bucket: str) -> dict | None:
    try:
        return json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchBucketPolicy":
            return None
        raise


def _policy_public(s3, bucket: str) -> tuple[list[str], str]:
    """Returns (reasons, method).

    method 'aws': GetBucketPolicyStatus was consulted. IsPublic=false is authoritative (nothing is public).
    IsPublic=true is only a policy-wide gate: it covers *any* public grant (e.g. anonymous PutObject), so
    each statement is still evaluated for a read action and for caller-restricting conditions — an unrelated
    public-write statement must not make a VPC-restricted read statement look public.
    method 'local': the API was unavailable (mock / permission); the parser alone decided.
    """
    aws_says_public: bool | None = None
    try:
        status = s3.get_bucket_policy_status(Bucket=bucket).get("PolicyStatus", {})
        if "IsPublic" in status:            # a real answer (mocks may return an empty status)
            aws_says_public = bool(status["IsPublic"])
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchBucketPolicy":
            return [], "aws"
    if aws_says_public is False:
        return [], "aws"
    policy = _load_policy(s3, bucket)
    if policy is None:
        return [], "aws" if aws_says_public is not None else "local"
    return [f"policy:{sid}" for sid in policy_public_statements(policy)], ("aws" if aws_says_public else "local")


def run(session, account_id: str, region: str, result: CheckResult) -> None:
    s3 = session.client("s3", region_name=region)
    account_bpa = _account_bpa(session, account_id, region, result)
    buckets = [b["Name"] for b in s3.list_buckets()["Buckets"]]
    for name in buckets:
        result.resources_scanned += 1
        try:
            bucket_bpa = _bucket_bpa(s3, name)
            effective = {k: bool(account_bpa.get(k) or bucket_bpa.get(k)) for k in BPA_KEYS}
            reasons: list[str] = []
            if not effective["IgnorePublicAcls"]:
                reasons += _acl_public(s3, name)
            method = "n/a"
            if not effective["RestrictPublicBuckets"]:
                policy_reasons, method = _policy_public(s3, name)
                reasons += policy_reasons
        except ClientError as e:
            result.errors.append(f"{name}: {e.response['Error']['Code']}")
            continue
        if reasons:
            result.findings.append(Finding(
                resource=f"arn:aws:s3:::{name}", region="global",
                detail={"bucket": name, "public_via": reasons, "policy_evaluation": method,
                        "effective_block_public_access": effective},
            ))
