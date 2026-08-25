"""Check registry.

Each check module exposes:
    CHECK_ID: str
    TITLE: str
    SCOPE: "global" | "regional"
    run(session, account_id, region, result) -> None   # appends findings/errors to result

Boto errors are caught by the runner (see runner.py), so checks stay simple.
"""
from . import ebs_unencrypted, iam_mfa, s3_public, sg_open

ALL_CHECKS = [s3_public, iam_mfa, ebs_unencrypted, sg_open]
BY_ID = {m.CHECK_ID: m for m in ALL_CHECKS}
