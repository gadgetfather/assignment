"""Unit tests — no AWS needed. Cover check classification, status derivation, exceptions,
the 'cannot run' path, history persistence and account-level errors."""
from datetime import date, datetime

import json

import boto3
import pytest
from botocore.stub import Stubber

from aws_audit.checks import ebs_unencrypted, iam_mfa, s3_public, sg_open
from aws_audit.checks.s3_public import policy_public_statements
from aws_audit.exceptions import ExceptionRule, apply_exceptions, load_exceptions
from aws_audit.models import AccountResult, CheckResult, Finding, RunResult, Status
from aws_audit.runner import run_check
from aws_audit.store import HistoryStore


def _client(service):
    return boto3.client(service, region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="x")


class StubSession:
    """session.client(service) returning pre-built stubbed clients."""
    def __init__(self, **clients):
        self._c = clients

    def client(self, service, **kw):
        return self._c[service]


def _rule(**kw):
    base = dict(check="sg_open_ingress", resource="arn:aws:ec2:*:security-group/sg-1",
                reason="r", approved_by="a", expires=date(2099, 1, 1))
    return ExceptionRule(**{**base, **kw})


def _stmt(**kw):
    st = {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}
    st.update(kw)
    return {"Statement": [st]}


# ---------- S3 policy classification (local fallback) ----------

def test_policy_public_plain_wildcard():
    assert policy_public_statements(_stmt(Sid="P")) == ["P"]


def test_policy_public_despite_non_restrictive_condition():
    # aws:SecureTransport only forces HTTPS; anonymous callers still get the object
    assert policy_public_statements(_stmt(Sid="P", Condition={"Bool": {"aws:SecureTransport": "true"}})) == ["P"]


def test_policy_not_public_when_condition_restricts_caller():
    for cond in ({"StringEquals": {"aws:SourceVpce": "vpce-1"}},
                 {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}},
                 {"StringEquals": {"aws:PrincipalOrgID": "o-abc"}}):
        assert policy_public_statements(_stmt(Condition=cond)) == []


def test_policy_wildcard_actions_are_matched():
    for action in ("s3:GetObject*", "s3:Get*", "s3:*", "*", ["s3:PutObject", "S3:GETOBJECT"]):
        assert policy_public_statements(_stmt(Sid="P", Action=action)) == ["P"], action


def test_policy_broad_or_negated_conditions_do_not_restrict():
    for cond in ({"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}},
                 {"IpAddress": {"aws:SourceIp": ["10.0.0.0/8", "::/0"]}},
                 {"NotIpAddress": {"aws:SourceIp": "203.0.113.0/24"}},
                 {"StringLike": {"aws:PrincipalArn": "*"}},
                 {"StringEqualsIfExists": {"aws:SourceVpce": "vpce-1"}}):
        assert policy_public_statements(_stmt(Sid="P", Condition=cond)) == ["P"], cond


def test_policy_ip_conditions_follow_s3_width_thresholds():
    public = ("0.0.0.0/1", "1.0.0.0/7", "2001:db8::/16", ["203.0.113.0/24", "0.0.0.0/1"])
    private = ("203.0.113.0/24", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "8.0.0.0/8", "2001:db8::/32", "not-an-ip")
    for cidr in public:
        assert policy_public_statements(_stmt(Sid="P", Condition={"IpAddress": {"aws:SourceIp": cidr}})) == ["P"], cidr
    for cidr in private:
        assert policy_public_statements(_stmt(Condition={"IpAddress": {"aws:SourceIp": cidr}})) == [], cidr


def test_policy_notaction_and_principal_arrays():
    st = _stmt(Sid="P"); st["Statement"][0].pop("Action")
    st["Statement"][0]["NotAction"] = "s3:PutObject"           # everything except PutObject -> read allowed
    assert policy_public_statements(st) == ["P"]
    st["Statement"][0]["NotAction"] = ["s3:Get*", "s3:ListBucket"]   # all reads excluded
    assert policy_public_statements(st) == []
    assert policy_public_statements(_stmt(Sid="P", Principal={"AWS": ["arn:aws:iam::111:root", "*"]})) == ["P"]
    assert policy_public_statements(_stmt(Principal={"AWS": ["arn:aws:iam::111:root"]})) == []
    assert policy_public_statements(_stmt(Principal={"Service": "*"})) == []


def test_policy_single_object_statement_is_accepted():
    single = {"Statement": {"Sid": "P", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
                            "Resource": "arn:aws:s3:::b/*"}}
    assert policy_public_statements(single) == ["P"]
    assert policy_public_statements({"Statement": None}) == []
    assert policy_public_statements({}) == []


def test_policy_not_public_for_deny_or_named_principal_or_write_only():
    assert policy_public_statements(_stmt(Effect="Deny")) == []
    assert policy_public_statements(_stmt(Principal={"AWS": "arn:aws:iam::111:root"})) == []
    assert policy_public_statements(_stmt(Action="s3:PutObject")) == []


def test_s3_check_combines_account_and_bucket_block_public_access():
    """Bucket has a public ACL, but the *account* has IgnorePublicAcls on -> not public."""
    s3, s3c = _client("s3"), _client("s3control")
    with Stubber(s3) as st, Stubber(s3c) as stc:
        stc.add_response("get_public_access_block", {"PublicAccessBlockConfiguration": {
            "BlockPublicAcls": False, "IgnorePublicAcls": True, "BlockPublicPolicy": False, "RestrictPublicBuckets": False}},
            {"AccountId": "111"})
        st.add_response("list_buckets", {"Buckets": [{"Name": "b"}]})
        st.add_client_error("get_public_access_block", "NoSuchPublicAccessBlockConfiguration")
        # ACL is skipped because IgnorePublicAcls is effective; policy status says not public
        st.add_response("get_bucket_policy_status", {"PolicyStatus": {"IsPublic": False}}, {"Bucket": "b"})
        res = run_check(s3_public, StubSession(s3=s3, s3control=s3c), "111", ["us-east-1"], [])
    assert res.status == Status.PASS and res.resources_scanned == 1


def _s3_with_policy(policy_doc, is_public=True):
    s3, s3c = _client("s3"), _client("s3control")
    st, stc = Stubber(s3), Stubber(s3c)
    stc.add_client_error("get_public_access_block", "NoSuchPublicAccessBlockConfiguration")
    st.add_response("list_buckets", {"Buckets": [{"Name": "b"}]})
    st.add_client_error("get_public_access_block", "NoSuchPublicAccessBlockConfiguration")
    st.add_response("get_bucket_acl", {"Owner": {"ID": "o"}, "Grants": []}, {"Bucket": "b"})
    st.add_response("get_bucket_policy_status", {"PolicyStatus": {"IsPublic": is_public}}, {"Bucket": "b"})
    if is_public:
        st.add_response("get_bucket_policy", {"Policy": json.dumps(policy_doc)}, {"Bucket": "b"})
    st.activate(); stc.activate()
    return StubSession(s3=s3, s3control=s3c)


def test_s3_check_uses_aws_policy_status_then_requires_read_action():
    # AWS says public AND the statement grants read (with a condition AWS already judged non-restrictive)
    doc = _stmt(Sid="Read", Condition={"Bool": {"aws:SecureTransport": "true"}})
    res = run_check(s3_public, _s3_with_policy(doc), "111", ["us-east-1"], [])
    assert res.status == Status.FAIL
    assert res.findings[0].detail["public_via"] == ["policy:Read"]
    assert res.findings[0].detail["policy_evaluation"] == "aws"


def test_s3_public_upload_only_bucket_is_not_publicly_readable():
    # GetBucketPolicyStatus returns IsPublic=true for anonymous PutObject; that is not a *read* finding
    doc = _stmt(Sid="Drop", Action="s3:PutObject")
    res = run_check(s3_public, _s3_with_policy(doc), "111", ["us-east-1"], [])
    assert res.status == Status.PASS and res.findings == []


def test_s3_mixed_policy_public_write_does_not_make_restricted_read_public():
    # IsPublic=true because of the anonymous PutObject statement; the GetObject statement is VPC-restricted
    doc = {"Statement": [
        {"Sid": "Drop", "Effect": "Allow", "Principal": "*", "Action": "s3:PutObject", "Resource": "arn:aws:s3:::b/*"},
        {"Sid": "VpcRead", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*",
         "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-1"}}}]}
    res = run_check(s3_public, _s3_with_policy(doc), "111", ["us-east-1"], [])
    assert res.status == Status.PASS and res.findings == []


def test_s3_aws_not_public_short_circuits():
    res = run_check(s3_public, _s3_with_policy(None, is_public=False), "111", ["us-east-1"], [])
    assert res.status == Status.PASS


# ---------- EBS / SG / IAM detection ----------

def test_ebs_flags_only_unencrypted_volumes():
    ec2 = _client("ec2")
    with Stubber(ec2) as st:
        st.add_response("describe_volumes", {"Volumes": [
            {"VolumeId": "vol-enc", "Encrypted": True, "Size": 8, "State": "in-use", "Attachments": []},
            {"VolumeId": "vol-plain", "Encrypted": False, "Size": 100, "State": "available", "Attachments": []}]})
        res = run_check(ebs_unencrypted, StubSession(ec2=ec2), "111", ["us-east-1"], [])
    assert res.status == Status.FAIL and res.resources_scanned == 2
    assert [f.detail["volume_id"] for f in res.findings] == ["vol-plain"]
    assert res.findings[0].resource == "arn:aws:ec2:us-east-1:111:volume/vol-plain"


def test_sg_flags_ipv4_and_ipv6_world_open_but_not_private_cidrs():
    ec2 = _client("ec2")
    with Stubber(ec2) as st:
        st.add_response("describe_security_groups", {"SecurityGroups": [
            {"GroupId": "sg-priv", "GroupName": "internal", "IpPermissions": [
                {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.0.0.0/16"}]}]},
            {"GroupId": "sg-v6", "GroupName": "v6", "IpPermissions": [
                {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}]},
            {"GroupId": "sg-all", "GroupName": "all", "IpPermissions": [
                {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]})
        res = run_check(sg_open, StubSession(ec2=ec2), "111", ["us-east-1"], [])
    ids = {f.detail["group_id"]: f.detail["open_rules"] for f in res.findings}
    assert set(ids) == {"sg-v6", "sg-all"}
    assert ids["sg-all"] == [{"protocol": "all", "ports": "all", "cidrs": ["0.0.0.0/0"]}]
    assert ids["sg-v6"][0]["ports"] == "22-22"


def test_iam_flags_users_without_mfa_and_notes_api_only():
    iam = _client("iam")
    with Stubber(iam) as st:
        st.add_response("list_users", {"Users": [
            {"UserName": u, "Arn": f"arn:aws:iam::111:user/{u}", "Path": "/", "UserId": ("AIDA" + u.upper()).ljust(21, "X"),
             "CreateDate": datetime(2026, 1, 1)} for u in ("alice", "bob", "bot")]})
        st.add_response("list_mfa_devices", {"MFADevices": [{"UserName": "alice", "SerialNumber": "arn:aws:iam::111:mfa/alice",
                                                             "EnableDate": datetime(2026, 1, 1)}]})
        st.add_response("list_mfa_devices", {"MFADevices": []})
        st.add_response("get_login_profile", {"LoginProfile": {"UserName": "bob", "CreateDate": datetime(2026, 1, 1)}})
        st.add_response("list_mfa_devices", {"MFADevices": []})
        st.add_client_error("get_login_profile", "NoSuchEntity")
        res = run_check(iam_mfa, StubSession(iam=iam), "111", ["us-east-1"], [])
    by_user = {f.detail["user"]: f.detail for f in res.findings}
    assert set(by_user) == {"bob", "bot"}
    assert by_user["bob"]["console_access"] is True
    assert by_user["bot"]["console_access"] is False and by_user["bot"]["note"]


# ---------- errors are ERROR, never PASS/FAIL, and never crash ----------

def test_access_denied_is_error_not_pass_or_fail():
    iam = _client("iam")
    with Stubber(iam) as stub:
        stub.add_client_error("list_users", service_error_code="AccessDenied",
                              service_message="not authorized to perform iam:ListUsers")
        res = run_check(iam_mfa, StubSession(iam=iam), "111", ["us-east-1"], [])
    assert res.status == Status.ERROR
    assert res.findings == []
    assert "permission denied" in res.errors[0]


def test_partial_error_with_no_findings_is_not_a_clean_pass():
    ec2 = _client("ec2")
    with Stubber(ec2) as stub:
        stub.add_response("describe_security_groups", {"SecurityGroups": []})
        stub.add_client_error("describe_security_groups", service_error_code="UnauthorizedOperation")
        res = run_check(sg_open, StubSession(ec2=ec2), "111", ["us-east-1", "eu-west-1"], [])
    assert res.status == Status.ERROR
    assert res.resources_scanned == 0 and len(res.errors) == 1


def test_unexpected_exception_does_not_crash_run():
    class Boom:
        def client(self, *a, **k):
            raise RuntimeError("bug")
    res = run_check(sg_open, Boom(), "111", ["us-east-1"], [])
    assert res.status == Status.ERROR and "RuntimeError" in res.errors[0]


def test_finalize_rules():
    r = CheckResult("c", "t", "111", Status.ERROR, resources_scanned=3)
    assert r.finalize().status == Status.PASS
    r.findings = [Finding("x", "r", status=Status.EXCEPTED)]
    assert r.finalize().status == Status.EXCEPTED
    r.findings.append(Finding("y", "r"))
    assert r.finalize().status == Status.FAIL


# ---------- exceptions ----------

def test_valid_exception_marks_finding_excepted():
    f = Finding("arn:aws:ec2:us-east-1:111:security-group/sg-1", "us-east-1")
    apply_exceptions([_rule()], "sg_open_ingress", "111", [f], today=date(2026, 8, 25))
    assert f.status == Status.EXCEPTED and f.exception.expires == "2099-01-01"


def test_expired_exception_reverts_to_fail_with_note():
    f = Finding("arn:aws:ec2:us-east-1:111:security-group/sg-1", "us-east-1")
    apply_exceptions([_rule(expires=date(2026, 1, 1))], "sg_open_ingress", "111", [f], today=date(2026, 8, 25))
    assert f.status == Status.FAIL
    assert "expired 2026-01-01" in f.note
    assert f.exception is not None      # still reported so the reviewer sees who approved it


def test_exception_scoped_to_other_account_or_check_does_not_apply():
    f = Finding("arn:aws:ec2:us-east-1:111:security-group/sg-1", "us-east-1")
    apply_exceptions([_rule(account="222"), _rule(check="ebs_unencrypted")],
                     "sg_open_ingress", "111", [f], today=date(2026, 8, 25))
    assert f.status == Status.FAIL and f.exception is None


def test_load_exceptions_requires_expiry(tmp_path):
    p = tmp_path / "e.yaml"
    p.write_text("- check: sg_open_ingress\n  resource: '*'\n  reason: r\n  approved_by: a\n")
    with pytest.raises(ValueError, match="expires"):
        load_exceptions(p)


# ---------- history + account-level errors ----------

def _run_with_two_accounts():
    ok = AccountResult("111", "prod", regions=["us-east-1"], checks=[
        CheckResult("sg_open_ingress", "t", "111", Status.FAIL,
                    findings=[Finding("arn:aws:ec2:us-east-1:111:security-group/sg-1", "us-east-1")]).finalize()])
    broken = AccountResult("unknown", "legacy", error="ProfileNotFound: legacy-readonly")
    return RunResult("run-1", "2026-08-25T00:00:00+00:00", "2026-08-25T00:00:01+00:00", [ok, broken])


def test_summary_counts_unreachable_accounts():
    s = _run_with_two_accounts().summary
    assert s["ACCOUNT_ERROR"] == 1 and s["FAIL"] == 1


def test_history_persists_account_errors_and_findings(tmp_path):
    store = HistoryStore(tmp_path / "h.db")
    store.save(_run_with_two_accounts())
    runs = store.recent_runs()
    assert runs[0]["summary"]["ACCOUNT_ERROR"] == 1
    assert runs[0]["unreachable_accounts"] == ["legacy"]
    assert store.account_history("legacy")[0]["error"].startswith("ProfileNotFound")
    assert store.status_history("sg_open_ingress")[0] == {
        "started_at": "2026-08-25T00:00:00+00:00", "account_id": "111", "status": "FAIL", "findings": 1}
    assert store.first_seen("sg_open_ingress", "arn:aws:ec2:us-east-1:111:security-group/sg-1") == "2026-08-25T00:00:00+00:00"
