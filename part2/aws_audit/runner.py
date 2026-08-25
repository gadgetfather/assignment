"""Run every check against every account and region; never let one failure abort the run."""
from __future__ import annotations

import logging
import uuid

from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

from .accounts import BOOTSTRAP_REGION, AccountSpec, EndpointSession, build_session, discover_regions
from .checks import ALL_CHECKS
from .exceptions import ExceptionRule, apply_exceptions
from .models import AccountResult, CheckResult, RunResult, Status, now_iso

log = logging.getLogger("aws_audit")

ACCESS_DENIED_CODES = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation",
                       "UnauthorizedAccess", "AuthorizationError", "Forbidden"}


def _describe_error(e: Exception) -> str:
    if isinstance(e, ClientError):
        code = e.response.get("Error", {}).get("Code", "ClientError")
        kind = "permission denied" if code in ACCESS_DENIED_CODES else "api error"
        return f"{kind}: {code}: {e.response.get('Error', {}).get('Message', '')}".strip()
    return f"{type(e).__name__}: {e}"


def run_check(module, session, account_id: str, regions: list[str], rules: list[ExceptionRule]) -> CheckResult:
    result = CheckResult(check_id=module.CHECK_ID, title=module.TITLE, account_id=account_id, status=Status.ERROR)
    targets = [BOOTSTRAP_REGION] if module.SCOPE == "global" else regions
    for region in targets:
        try:
            module.run(session, account_id, region, result)
        except (ClientError, BotoCoreError, NoCredentialsError) as e:
            msg = f"{region}: {_describe_error(e)}"
            log.warning("%s %s", module.CHECK_ID, msg)
            result.errors.append(msg)
        except Exception as e:  # a bug in a check must not take down the daily run
            msg = f"{region}: unexpected {type(e).__name__}: {e}"
            log.exception("%s %s", module.CHECK_ID, msg)
            result.errors.append(msg)
    apply_exceptions(rules, module.CHECK_ID, account_id, result.findings)
    return result.finalize()


def run_all(specs: list[AccountSpec], rules: list[ExceptionRule], endpoint_url: str | None = None,
            only: set[str] | None = None) -> RunResult:
    run = RunResult(run_id=str(uuid.uuid4()), started_at=now_iso())
    checks = [m for m in ALL_CHECKS if not only or m.CHECK_ID in only]
    for spec in specs:
        try:
            raw_session, account_id = build_session(spec, endpoint_url)
        except Exception as e:
            log.error("account %s: cannot authenticate: %s", spec.name, e)
            run.accounts.append(AccountResult(account_id="unknown", account_name=spec.name,
                                              error=_describe_error(e)))
            continue
        session = EndpointSession(raw_session, endpoint_url)
        acct = AccountResult(account_id=account_id, account_name=spec.name)
        if spec.regions:
            acct.regions = list(spec.regions)
        else:
            try:
                acct.regions = discover_regions(session)
            except Exception as e:
                log.error("account %s: cannot list regions: %s", spec.name, e)
                run.accounts.append(AccountResult(account_id=account_id, account_name=spec.name,
                                                  error=f"region discovery failed: {_describe_error(e)}"))
                continue
        for module in checks:
            log.info("account=%s check=%s", spec.name, module.CHECK_ID)
            acct.checks.append(run_check(module, session, account_id, acct.regions, rules))
        run.accounts.append(acct)
    run.finished_at = now_iso()
    return run
