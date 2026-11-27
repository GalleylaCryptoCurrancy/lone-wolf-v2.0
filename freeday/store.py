"""SQLite store: asset graph + exploration state + findings.

Two linked graphs, like the house workflow:
- assets: what exists (domain -> subdomain -> service -> endpoint)
- intents: what was tried, by which step, with what outcome
- findings: leads and verified findings, bound to an asset + evidence

Finding lifecycle: lead -> verified -> filed, or lead -> killed.
A lead is scanner output. Only a human PoC promotes it to verified.
"""
from __future__ import annotations

import functools
import json
import sqlite3
import threading
import time
from pathlib import Path


def _locked(fn):
    """Serialize store access: workers and the console share one Store."""
    @functools.wraps(fn)
    def wrapper(self, *a, **kw):
        with self._lock:
            return fn(self, *a, **kw)
    return wrapper

SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,            -- domain|subdomain|service|endpoint|ip
    value TEXT NOT NULL,
    parent_id INTEGER,
    first_seen REAL NOT NULL,
    UNIQUE(kind, value)
);
CREATE TABLE IF NOT EXISTS intents (
    id INTEGER PRIMARY KEY,
    run_id TEXT NOT NULL,
    step TEXT NOT NULL,            -- recon|crawl|scan|probe|verify
    target TEXT NOT NULL,
    tool TEXT,
    status TEXT NOT NULL,          -- planned|running|done|blocked|failed
    detail TEXT,
    created REAL NOT NULL,
    updated REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    asset_id INTEGER,
    title TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info',   -- critical|high|medium|low|info
    status TEXT NOT NULL DEFAULT 'lead',     -- lead|verified|killed|filed
    source_tool TEXT,
    evidence TEXT,                            -- file path or inline excerpt
    detail TEXT,
    created REAL NOT NULL,
    updated REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    program TEXT,
    target TEXT,
    started REAL NOT NULL,
    finished REAL,
    note TEXT
);
"""


class Store:
    def __init__(self, path: str | Path):
        self.path = str(path)
        self._lock = threading.RLock()
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self.db.commit()

    # -- assets ---------------------------------------------------------
    @_locked
    def add_asset(self, kind: str, value: str, parent_id: int | None = None) -> int:
        cur = self.db.execute(
            "INSERT OR IGNORE INTO assets(kind, value, parent_id, first_seen) VALUES (?,?,?,?)",
            (kind, value, parent_id, time.time()),
        )
        self.db.commit()
        if cur.lastrowid:
            return cur.lastrowid
        row = self.db.execute("SELECT id FROM assets WHERE kind=? AND value=?", (kind, value)).fetchone()
        return int(row["id"])

    @_locked
    def assets(self) -> list[dict]:
        return [dict(r) for r in self.db.execute("SELECT * FROM assets ORDER BY id")]

    # -- intents --------------------------------------------------------
    @_locked
    def add_intent(self, run_id: str, step: str, target: str, tool: str | None, status: str = "planned", detail: str = "") -> int:
        now = time.time()
        cur = self.db.execute(
            "INSERT INTO intents(run_id, step, target, tool, status, detail, created, updated) VALUES (?,?,?,?,?,?,?,?)",
            (run_id, step, target, tool, status, detail, now, now),
        )
        self.db.commit()
        return int(cur.lastrowid)

    @_locked
    def set_intent(self, intent_id: int, status: str, detail: str = "") -> None:
        self.db.execute(
            "UPDATE intents SET status=?, detail=?, updated=? WHERE id=?",
            (status, detail, time.time(), intent_id),
        )
        self.db.commit()

    @_locked
    def intents(self, run_id: str | None = None) -> list[dict]:
        if run_id:
            rows = self.db.execute("SELECT * FROM intents WHERE run_id=? ORDER BY id", (run_id,))
        else:
            rows = self.db.execute("SELECT * FROM intents ORDER BY id DESC LIMIT 500")
        return [dict(r) for r in rows]

    # -- findings -------------------------------------------------------
    @_locked
    def add_finding(self, title: str, severity: str = "info", asset_id: int | None = None,
                    source_tool: str = "", evidence: str = "", detail: str = "") -> int:
        now = time.time()
        cur = self.db.execute(
            "INSERT INTO findings(asset_id, title, severity, status, source_tool, evidence, detail, created, updated)"
            " VALUES (?,?,?, 'lead', ?,?,?,?,?)",
            (asset_id, title, severity, source_tool, evidence, detail, now, now),
        )
        self.db.commit()
        return int(cur.lastrowid)

    @_locked
    def append_finding_note(self, finding_id: int, note: str) -> None:
        """Append a dated note to a finding's detail (triage verdicts,
        operator remarks). Never changes the finding's status — status
        changes stay human decisions."""
        row = self.db.execute("SELECT detail FROM findings WHERE id=?", (finding_id,)).fetchone()
        if row is None:
            raise ValueError(f"no finding {finding_id}")
        detail = (row[0] or "") + f"\n[note {time.strftime('%Y-%m-%d %H:%M')}] {note}"
        self.db.execute("UPDATE findings SET detail=?, updated=? WHERE id=?",
                        (detail, time.time(), finding_id))
        self.db.commit()

    @_locked
    def set_finding_status(self, finding_id: int, status: str) -> None:
        if status not in ("lead", "verified", "killed", "filed"):
            raise ValueError(f"bad finding status {status}")
        self.db.execute("UPDATE findings SET status=?, updated=? WHERE id=?", (status, time.time(), finding_id))
        self.db.commit()

    @_locked
    def findings(self, status: str | None = None) -> list[dict]:
        if status:
            rows = self.db.execute("SELECT * FROM findings WHERE status=? ORDER BY id", (status,))
        else:
            rows = self.db.execute("SELECT * FROM findings ORDER BY id")
        return [dict(r) for r in rows]

    # -- runs -----------------------------------------------------------
    @_locked
    def start_run(self, run_id: str, program: str, target: str) -> None:
        self.db.execute(
            "INSERT OR REPLACE INTO runs(id, program, target, started) VALUES (?,?,?,?)",
            (run_id, program, target, time.time()),
        )
        self.db.commit()

    @_locked
    def finish_run(self, run_id: str, note: str = "") -> None:
        self.db.execute("UPDATE runs SET finished=?, note=? WHERE id=?", (time.time(), note, run_id))
        self.db.commit()

    @_locked
    def counts(self) -> dict:
        out = {}
        for tbl in ("assets", "intents", "findings"):
            out[tbl] = self.db.execute(f"SELECT COUNT(*) c FROM {tbl}").fetchone()["c"]
        out["verified"] = self.db.execute("SELECT COUNT(*) c FROM findings WHERE status='verified'").fetchone()["c"]
        out["leads"] = self.db.execute("SELECT COUNT(*) c FROM findings WHERE status='lead'").fetchone()["c"]
        return out

    @_locked
    def dump_json(self) -> str:
        return json.dumps(
            {"assets": self.assets(), "findings": self.findings(), "counts": self.counts()},
            indent=2, default=str,
        )
