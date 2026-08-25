"""aws-audit: daily AWS security posture check.

  aws-audit run  [--accounts accounts.yaml] [--exceptions exceptions.yaml] [--history history.db]
                 [--regions us-east-1 eu-west-1] [--endpoint-url http://localhost:5555] [--output out.json]
  aws-audit history [--history history.db] [--check sg_open_ingress] [--limit 10]

Exit codes: 0 = all PASS/EXCEPTED, 1 = at least one FAIL, 2 = at least one ERROR / unreachable account (and no FAIL).
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from .accounts import load_accounts
from .checks import BY_ID
from .exceptions import load_exceptions
from .models import Status
from .runner import run_all
from .store import HistoryStore


def _human_summary(run) -> str:
    lines = [f"run {run.run_id}  {run.started_at} -> {run.finished_at}"]
    for a in run.accounts:
        if a.error:
            lines.append(f"  [{a.account_name}] ERROR: {a.error}")
            continue
        lines.append(f"  [{a.account_name} {a.account_id}] regions={','.join(a.regions)}")
        for c in a.checks:
            n_fail = sum(f.status == Status.FAIL for f in c.findings)
            n_exc = sum(f.status == Status.EXCEPTED for f in c.findings)
            extra = f"  fail={n_fail} excepted={n_exc} scanned={c.resources_scanned}"
            if c.errors:
                extra += f"  errors={len(c.errors)}"
            lines.append(f"    {c.status.value:8} {c.check_id:20}{extra}")
            for e in c.errors[:3]:
                lines.append(f"             ! {e}")
    s = run.summary
    lines.append("  totals: " + "  ".join(f"{k}={v}" for k, v in s.items()))
    return "\n".join(lines)


def cmd_run(args) -> int:
    specs = load_accounts(args.accounts, args.regions)
    rules = load_exceptions(args.exceptions)
    only = set(args.check) if args.check else None
    unknown = (only or set()) - set(BY_ID)
    if unknown:
        sys.exit(f"unknown check(s): {sorted(unknown)}; available: {sorted(BY_ID)}")

    run = run_all(specs, rules, endpoint_url=args.endpoint_url, only=only)

    HistoryStore(args.history).save(run)
    payload = json.dumps(run.to_dict(), indent=2, default=str)
    if args.output:
        Path(args.output).write_text(payload)
        print(_human_summary(run), file=sys.stderr)
        print(f"wrote {args.output}; history in {args.history}", file=sys.stderr)
    else:
        print(payload)
        print(_human_summary(run), file=sys.stderr)

    s = run.summary
    if s["FAIL"]:
        return 1
    if s["ERROR"] or s["ACCOUNT_ERROR"]:
        return 2
    return 0


def cmd_history(args) -> int:
    store = HistoryStore(args.history)
    if args.check:
        rows = store.status_history(args.check, args.account, args.limit)
    elif args.account_name:
        rows = store.account_history(args.account_name, args.limit)
    else:
        rows = store.recent_runs(args.limit)
    print(json.dumps(rows, indent=2))
    return 0


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="aws-audit", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run all checks and append results to history")
    r.add_argument("--accounts", default="accounts.yaml", help="accounts config (optional)")
    r.add_argument("--exceptions", default="exceptions.yaml", help="accepted exceptions file (optional)")
    r.add_argument("--history", default="history.db", help="sqlite history file")
    r.add_argument("--regions", nargs="+", help="override regions for regional checks (default: all enabled regions)")
    r.add_argument("--endpoint-url", help="custom endpoint, e.g. a local moto server")
    r.add_argument("--output", help="write JSON report here instead of stdout")
    r.add_argument("--check", nargs="+", help="run only these check ids")
    r.set_defaults(fn=cmd_run)

    h = sub.add_parser("history", help="show previous runs")
    h.add_argument("--history", default="history.db")
    h.add_argument("--check", help="status timeline for one check id")
    h.add_argument("--account", help="filter --check timeline by account id")
    h.add_argument("--account-name", help="reachability/regions timeline for one configured account")
    h.add_argument("--limit", type=int, default=10)
    h.set_defaults(fn=cmd_history)

    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(levelname)s %(name)s: %(message)s", stream=sys.stderr)
    sys.exit(args.fn(args))


if __name__ == "__main__":
    main()
