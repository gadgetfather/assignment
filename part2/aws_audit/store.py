"""SQLite history store: every run is appended, never overwritten."""
from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict
from pathlib import Path

from .models import RunResult

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id      TEXT PRIMARY KEY,
    started_at  TEXT NOT NULL,
    finished_at TEXT,
    summary     TEXT NOT NULL          -- json {PASS:n, FAIL:n, ..., ACCOUNT_ERROR:n}
);
CREATE TABLE IF NOT EXISTS account_results (
    run_id       TEXT NOT NULL REFERENCES runs(run_id),
    account_name TEXT NOT NULL,
    account_id   TEXT NOT NULL,        -- 'unknown' when authentication failed
    regions      TEXT,                 -- json list actually scanned
    error        TEXT,                 -- non-null => account could not be scanned
    PRIMARY KEY (run_id, account_name)
);
CREATE TABLE IF NOT EXISTS check_results (
    run_id        TEXT NOT NULL REFERENCES runs(run_id),
    account_id    TEXT NOT NULL,
    account_name  TEXT,
    check_id      TEXT NOT NULL,
    status        TEXT NOT NULL,
    resources     INTEGER,
    finding_count INTEGER,
    errors        TEXT,                -- json list
    PRIMARY KEY (run_id, account_name, check_id)   -- two configured names may resolve to one account id
);
CREATE TABLE IF NOT EXISTS findings (
    run_id     TEXT NOT NULL REFERENCES runs(run_id),
    account_id TEXT NOT NULL,
    check_id   TEXT NOT NULL,
    resource   TEXT NOT NULL,
    region     TEXT,
    status     TEXT NOT NULL,
    detail     TEXT,                   -- json
    exception  TEXT,                   -- json or null
    note       TEXT
);
CREATE INDEX IF NOT EXISTS findings_resource ON findings(check_id, resource);
"""


class HistoryStore:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.conn = sqlite3.connect(self.path)
        self.conn.executescript(SCHEMA)

    def save(self, run: RunResult) -> None:
        c = self.conn
        with c:
            c.execute("INSERT INTO runs VALUES (?,?,?,?)",
                      (run.run_id, run.started_at, run.finished_at, json.dumps(run.summary)))
            for acct in run.accounts:
                c.execute("INSERT INTO account_results VALUES (?,?,?,?,?)",
                          (run.run_id, acct.account_name, acct.account_id, json.dumps(acct.regions), acct.error))
                for chk in acct.checks:
                    c.execute(
                        "INSERT INTO check_results VALUES (?,?,?,?,?,?,?,?)",
                        (run.run_id, acct.account_id, acct.account_name, chk.check_id,
                         chk.status.value, chk.resources_scanned, len(chk.findings),
                         json.dumps(chk.errors)),
                    )
                    c.executemany(
                        "INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?)",
                        [(run.run_id, acct.account_id, chk.check_id, f.resource, f.region,
                          f.status.value, json.dumps(f.detail),
                          json.dumps(asdict(f.exception)) if f.exception else None, f.note)
                         for f in chk.findings],
                    )

    def recent_runs(self, limit: int = 10) -> list[dict]:
        rows = self.conn.execute(
            "SELECT run_id, started_at, finished_at, summary FROM runs ORDER BY started_at DESC LIMIT ?",
            (limit,)).fetchall()
        out = []
        for run_id, started, finished, summary in rows:
            failed_accounts = [r[0] for r in self.conn.execute(
                "SELECT account_name FROM account_results WHERE run_id=? AND error IS NOT NULL", (run_id,))]
            out.append({"run_id": run_id, "started_at": started, "finished_at": finished,
                        "summary": json.loads(summary), "unreachable_accounts": failed_accounts})
        return out

    def account_history(self, account_name: str, limit: int = 30) -> list[dict]:
        rows = self.conn.execute(
            "SELECT r.started_at, a.account_id, a.regions, a.error FROM account_results a JOIN runs r USING(run_id) "
            "WHERE a.account_name=? ORDER BY r.started_at DESC LIMIT ?", (account_name, limit))
        return [{"started_at": r[0], "account_id": r[1], "regions": json.loads(r[2] or "[]"), "error": r[3]}
                for r in rows]

    def status_history(self, check_id: str, account_id: str | None = None, limit: int = 30) -> list[dict]:
        q = ("SELECT r.started_at, c.account_id, c.status, c.finding_count FROM check_results c "
             "JOIN runs r USING(run_id) WHERE c.check_id=?")
        args: list = [check_id]
        if account_id:
            q += " AND c.account_id=?"
            args.append(account_id)
        q += " ORDER BY r.started_at DESC LIMIT ?"
        args.append(limit)
        return [{"started_at": r[0], "account_id": r[1], "status": r[2], "findings": r[3]}
                for r in self.conn.execute(q, args)]

    def first_seen(self, check_id: str, resource: str) -> str | None:
        """When did this resource first show up as failing? Useful for 'how long has this been red'."""
        row = self.conn.execute(
            "SELECT MIN(r.started_at) FROM findings f JOIN runs r USING(run_id) WHERE f.check_id=? AND f.resource=?",
            (check_id, resource)).fetchone()
        return row[0] if row else None
