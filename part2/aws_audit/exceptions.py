"""Accepted-risk exceptions loaded from a YAML file.

exceptions.yaml:
  - check: sg_open_ingress
    resource: "arn:aws:ec2:*:security-group/sg-0abc*"   # fnmatch glob against the finding's resource
    account: "123456789012"                              # optional, default any
    reason: "Public load balancer, ports 80/443 only"
    approved_by: "jane@example.com"
    ticket: "SEC-142"
    expires: 2026-12-31

An expired exception is NOT applied; the finding reverts to FAIL with a note, so
exceptions can't quietly become permanent.
"""
from __future__ import annotations

import fnmatch
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path

import yaml

from .models import Exception_, Finding, Status


@dataclass
class ExceptionRule:
    check: str
    resource: str
    reason: str
    approved_by: str
    expires: date
    account: str | None = None
    ticket: str | None = None

    def matches(self, check_id: str, account_id: str, finding: Finding) -> bool:
        return (
            self.check == check_id
            and (self.account in (None, "*", account_id))
            and fnmatch.fnmatchcase(finding.resource, self.resource)
        )

    def expired(self, today: date) -> bool:
        return today > self.expires


def _to_date(v) -> date:
    if isinstance(v, datetime):
        return v.date()
    if isinstance(v, date):
        return v
    return date.fromisoformat(str(v))


def load_exceptions(path: str | Path | None) -> list[ExceptionRule]:
    if not path or not Path(path).exists():
        return []
    raw = yaml.safe_load(Path(path).read_text()) or []
    rules = []
    for i, r in enumerate(raw):
        missing = [k for k in ("check", "resource", "reason", "approved_by", "expires") if k not in r]
        if missing:
            raise ValueError(f"exception #{i} missing required fields: {missing}")
        rules.append(ExceptionRule(
            check=r["check"], resource=str(r["resource"]), reason=r["reason"],
            approved_by=r["approved_by"], expires=_to_date(r["expires"]),
            account=str(r["account"]) if r.get("account") is not None else None,
            ticket=r.get("ticket"),
        ))
    return rules


def apply_exceptions(rules: list[ExceptionRule], check_id: str, account_id: str,
                     findings: list[Finding], today: date | None = None) -> None:
    today = today or date.today()
    for f in findings:
        for rule in rules:
            if not rule.matches(check_id, account_id, f):
                continue
            exc = Exception_(reason=rule.reason, approved_by=rule.approved_by,
                             expires=rule.expires.isoformat(), ticket=rule.ticket)
            if rule.expired(today):
                f.status = Status.FAIL
                f.exception = exc
                f.note = f"exception expired {rule.expires.isoformat()}; needs re-approval"
            else:
                f.status = Status.EXCEPTED
                f.exception = exc
                f.note = None
                break   # a valid exception wins over an expired one
