"""SQLite persistence: emails, analysis results, progress events, tool cache, feedback.

The UI process only reads from here, so the worker and Streamlit stay decoupled.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from typing import Any

from .config import load

_LOCK = threading.RLock()
_CONN: sqlite3.Connection | None = None

SCHEMA = """
CREATE TABLE IF NOT EXISTS emails (
    message_id   TEXT PRIMARY KEY,
    received_at  REAL,
    subject      TEXT,
    sender       TEXT,
    source       TEXT,
    status       TEXT,            -- queued | stage1 | investigating | done | error
    parsed_json  TEXT,
    stage1_json  TEXT,
    verdict_json TEXT,
    label        TEXT,
    risk_score   INTEGER,
    severity     TEXT,
    spam_prob    REAL,
    max_phish    REAL,
    n_links      INTEGER,
    error        TEXT,
    updated_at   REAL
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id TEXT, ts REAL, stage TEXT, payload TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_mid ON events(message_id);
CREATE TABLE IF NOT EXISTS tool_cache (key TEXT PRIMARY KEY, value TEXT, expires REAL);
CREATE TABLE IF NOT EXISTS feedback (
    message_id TEXT, ts REAL, correct INTEGER, true_label TEXT, note TEXT
);
CREATE TABLE IF NOT EXISTS worker_status (id INTEGER PRIMARY KEY CHECK (id = 1), ts REAL, state TEXT, detail TEXT);
"""


def conn() -> sqlite3.Connection:
    global _CONN
    with _LOCK:
        if _CONN is None:
            cfg = load()
            path = cfg.path(cfg["storage"]["db_path"])
            _CONN = sqlite3.connect(str(path), check_same_thread=False, timeout=30)
            _CONN.row_factory = sqlite3.Row
            _CONN.executescript(SCHEMA)
            _CONN.commit()
        return _CONN


def _exec(sql: str, params: tuple = ()) -> sqlite3.Cursor:
    with _LOCK:
        c = conn()
        cur = c.execute(sql, params)
        c.commit()
        return cur


def _query(sql: str, params: tuple = ()) -> list[sqlite3.Row]:
    with _LOCK:
        return conn().execute(sql, params).fetchall()


# ---------------------------------------------------------------- emails
def email_exists(message_id: str) -> bool:
    return bool(_query("SELECT 1 FROM emails WHERE message_id=?", (message_id,)))


def upsert_email(message_id: str, **fields: Any) -> None:
    fields["updated_at"] = time.time()
    for k in ("parsed_json", "stage1_json", "verdict_json"):
        if k in fields and not isinstance(fields[k], (str, type(None))):
            fields[k] = json.dumps(fields[k], default=str)
    if email_exists(message_id):
        sets = ", ".join(f"{k}=?" for k in fields)
        _exec(f"UPDATE emails SET {sets} WHERE message_id=?", (*fields.values(), message_id))
    else:
        fields.setdefault("received_at", time.time())
        cols = ", ".join(["message_id", *fields])
        qs = ", ".join("?" * (len(fields) + 1))
        _exec(f"INSERT INTO emails ({cols}) VALUES ({qs})", (message_id, *fields.values()))


def list_emails(limit: int = 50, real_only: bool | None = None) -> list[dict]:
    """Emails for the dashboards. With ui.real_email_only (default on) only real Gmail emails (source 'imap')
    received on/after email.start_date are listed - no samples, pasted or older emails."""
    cfg = load()
    if real_only is None:
        real_only = cfg.get("ui", {}).get("real_email_only", True)
    where, params = "", []
    if real_only:
        from datetime import datetime

        from .worker import start_date

        where = "WHERE source = 'imap' AND received_at >= ? "
        params.append(datetime.combine(start_date(), datetime.min.time()).timestamp())
    rows = _query("SELECT message_id, received_at, subject, sender, source, status, label, risk_score, severity, "
                  f"spam_prob, max_phish, n_links, error FROM emails {where}ORDER BY received_at DESC LIMIT ?",
                  (*params, limit))
    return [dict(r) for r in rows]


def get_email(message_id: str) -> dict | None:
    rows = _query("SELECT * FROM emails WHERE message_id=?", (message_id,))
    if not rows:
        return None
    d = dict(rows[0])
    for k in ("parsed_json", "stage1_json", "verdict_json"):
        d[k.replace("_json", "")] = json.loads(d[k]) if d.get(k) else None
    return d


def delete_all() -> None:
    for t in ("emails", "events", "feedback"):
        _exec(f"DELETE FROM {t}")


# ---------------------------------------------------------------- events (agent trace)
def add_event(message_id: str, stage: str, payload: Any = None) -> None:
    _exec("INSERT INTO events (message_id, ts, stage, payload) VALUES (?,?,?,?)",
          (message_id, time.time(), stage, json.dumps(payload, default=str) if payload is not None else None))


def clear_events(message_id: str) -> None:
    _exec("DELETE FROM events WHERE message_id=? AND stage NOT LIKE 'action:%'", (message_id,))


def get_events(message_id: str) -> list[dict]:
    rows = _query("SELECT ts, stage, payload FROM events WHERE message_id=? ORDER BY id", (message_id,))
    return [{"ts": r["ts"], "stage": r["stage"], "payload": json.loads(r["payload"]) if r["payload"] else None}
            for r in rows]


# ---------------------------------------------------------------- tool cache
def cache_get(key: str) -> Any | None:
    rows = _query("SELECT value, expires FROM tool_cache WHERE key=?", (key,))
    if rows and rows[0]["expires"] > time.time():
        return json.loads(rows[0]["value"])
    return None


def cache_set(key: str, value: Any, ttl_h: float) -> None:
    _exec("INSERT OR REPLACE INTO tool_cache (key, value, expires) VALUES (?,?,?)",
          (key, json.dumps(value, default=str), time.time() + ttl_h * 3600))


# ---------------------------------------------------------------- feedback + worker status
def add_feedback(message_id: str, correct: bool, true_label: str = "", note: str = "") -> None:
    _exec("INSERT INTO feedback VALUES (?,?,?,?,?)", (message_id, time.time(), int(correct), true_label, note))


def set_worker_status(state: str, detail: str = "") -> None:
    _exec("INSERT OR REPLACE INTO worker_status (id, ts, state, detail) VALUES (1,?,?,?)", (time.time(), state, detail))


def get_worker_status() -> dict | None:
    rows = _query("SELECT ts, state, detail FROM worker_status WHERE id=1")
    return dict(rows[0]) if rows else None


def stats() -> dict:
    rows = _query("SELECT label, severity, COUNT(*) n FROM emails WHERE label IS NOT NULL GROUP BY label, severity")
    return {"by_label_severity": [dict(r) for r in rows],
            "total": _query("SELECT COUNT(*) n FROM emails")[0]["n"],
            "feedback": _query("SELECT COUNT(*) n, SUM(correct) ok FROM feedback")[0]["n"]}
