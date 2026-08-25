"""Seed a running moto server with a mix of good and bad resources so every check has something to find.

    moto_server -p 5555 &
    python seed_moto.py --endpoint-url http://localhost:5555
"""
from __future__ import annotations

import argparse
import json

import boto3

FAKE = dict(aws_access_key_id="testing", aws_secret_access_key="testing", region_name="us-east-1")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--endpoint-url", default="http://localhost:5555")
    ap.add_argument("--update-exceptions", metavar="PATH",
                    help="rewrite the sg_open_ingress entry in this exceptions file to the seeded 'public-web' group id")
    args = ap.parse_args()
    ep = args.endpoint_url
    c = lambda svc, region="us-east-1": boto3.client(svc, endpoint_url=ep, **{**FAKE, "region_name": region})

    # --- S3: one private, one public via ACL, one public via policy, one public-but-blocked ---
    s3 = c("s3")
    for b in ("private-logs", "public-acl-bucket", "public-policy-bucket", "blocked-public-bucket",
              "public-https-only-bucket", "vpc-only-bucket"):
        s3.create_bucket(Bucket=b)
    s3.put_bucket_acl(Bucket="public-acl-bucket", ACL="public-read")
    policy = {"Version": "2012-10-17", "Statement": [{"Sid": "PublicRead", "Effect": "Allow", "Principal": "*",
               "Action": "s3:GetObject", "Resource": "arn:aws:s3:::public-policy-bucket/*"}]}
    s3.put_bucket_policy(Bucket="public-policy-bucket", Policy=json.dumps(policy))
    # Principal:* with a Condition that does NOT restrict the caller -> still public (reviewer's case)
    https_only = {"Version": "2012-10-17", "Statement": [{"Sid": "PublicReadHttpsOnly", "Effect": "Allow",
                  "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::public-https-only-bucket/*",
                  "Condition": {"Bool": {"aws:SecureTransport": "true"}}}]}
    s3.put_bucket_policy(Bucket="public-https-only-bucket", Policy=json.dumps(https_only))
    # Principal:* but restricted to a VPC endpoint -> not public
    vpc_only = {"Version": "2012-10-17", "Statement": [{"Sid": "VpcOnly", "Effect": "Allow", "Principal": "*",
                "Action": "s3:GetObject", "Resource": "arn:aws:s3:::vpc-only-bucket/*",
                "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-0123456789abcdef0"}}}]}
    s3.put_bucket_policy(Bucket="vpc-only-bucket", Policy=json.dumps(vpc_only))
    s3.put_bucket_acl(Bucket="blocked-public-bucket", ACL="public-read")
    s3.put_public_access_block(Bucket="blocked-public-bucket", PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})

    # --- IAM: one with MFA, one console user without, one API-only user without ---
    iam = c("iam")
    for u in ("alice", "bob", "ci-bot"):
        iam.create_user(UserName=u)
    iam.create_login_profile(UserName="alice", Password="Xx-not-real-1234!")
    iam.create_login_profile(UserName="bob", Password="Xx-not-real-1234!")
    dev = iam.create_virtual_mfa_device(VirtualMFADeviceName="alice-mfa")["VirtualMFADevice"]["SerialNumber"]
    iam.enable_mfa_device(UserName="alice", SerialNumber=dev, AuthenticationCode1="123456", AuthenticationCode2="654321")

    # --- EC2 in two regions: encrypted + unencrypted volumes, open + closed security groups ---
    for region in ("us-east-1", "eu-west-1"):
        ec2 = c("ec2", region)
        az = f"{region}a"
        ec2.create_volume(Size=8, AvailabilityZone=az, Encrypted=True)
        ec2.create_volume(Size=100, AvailabilityZone=az, Encrypted=False)
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
        good = ec2.create_security_group(GroupName="app-internal", Description="internal only", VpcId=vpc)["GroupId"]
        ec2.authorize_security_group_ingress(GroupId=good, IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.0.0.0/16"}]}])
        web = ec2.create_security_group(GroupName="public-web", Description="ALB", VpcId=vpc)["GroupId"]
        ec2.authorize_security_group_ingress(GroupId=web, IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
        if region == "us-east-1":
            bad = ec2.create_security_group(GroupName="wide-open", Description="oops", VpcId=vpc)["GroupId"]
            ec2.authorize_security_group_ingress(GroupId=bad, IpPermissions=[
                {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}])
            print("public-web sg (to except in exceptions.yaml):", web)
            if args.update_exceptions:
                import re
                from pathlib import Path
                path = Path(args.update_exceptions)
                txt = re.sub(r'(security-group/)sg-[0-9a-f]+', rf'\g<1>{web}', path.read_text(), count=1)
                path.write_text(txt)
                print("updated", path)
    print("seeded", ep)


if __name__ == "__main__":
    main()
