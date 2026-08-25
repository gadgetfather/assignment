"""Data model shared by checks, storage and reporting."""
from __future__ import annotations

import enum
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any


class Status(str, enum.Enum):
    PASS = "PASS"          # check ran, nothing wrong
    FAIL = "FAIL"          # check ran, at least one un-excepted problem
    EXCEPTED = "EXCEPTED"  # check ran, problems found but all covered by a valid exception
    ERROR = "ERROR"        # check could not run (permissions, API failure) — NOT a pass, NOT a fail


@dataclass
class Exception_:
    """An accepted-risk exception applied to a finding."""
    reason: str
    approved_by: str
    expires: str            # ISO date
    ticket: str | None = None


@dataclass
class Finding:
    """One offending resource. A check with zero findings passes."""
    resource: str
    region: str
    detail: dict[str, Any] = field(default_factory=dict)
    status: Status = Status.FAIL
    exception: Exception_ | None = None
    note: str | None = None   # e.g. "exception expired 2026-08-01"


@dataclass
class CheckResult:
    check_id: str
    title: str
    account_id: str
    status: Status
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)   # per-region / per-call errors
    resources_scanned: int = 0

    def finalize(self) -> "CheckResult":
        """Derive the check-level status from findings + errors."""
        if self.errors and not self.findings and self.resources_scanned == 0:
            self.status = Status.ERROR
        elif any(f.status == Status.FAIL for f in self.findings):
            self.status = Status.FAIL
        elif self.findings:            # all findings excepted
            self.status = Status.EXCEPTED
        elif self.errors:              # partial scan with nothing found: not a clean pass
            self.status = Status.ERROR
        else:
            self.status = Status.PASS
        return self


@dataclass
class AccountResult:
    account_id: str
    account_name: str
    regions: list[str] = field(default_factory=list)   # regions actually scanned by regional checks
    checks: list[CheckResult] = field(default_factory=list)
    error: str | None = None       # could not even authenticate to the account


@dataclass
class RunResult:
    run_id: str
    started_at: str
    finished_at: str | None = None
    accounts: list[AccountResult] = field(default_factory=list)

    @property
    def summary(self) -> dict[str, int]:
        """Check-level counts plus ACCOUNT_ERROR: accounts that could not be scanned at all."""
        counts = {s.value: 0 for s in Status}
        counts["ACCOUNT_ERROR"] = 0
        for a in self.accounts:
            if a.error:
                counts["ACCOUNT_ERROR"] += 1
            for c in a.checks:
                counts[c.status.value] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["summary"] = self.summary
        return d


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
