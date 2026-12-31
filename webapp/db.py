"""SQLite storage for the web dashboard: accounts, settings and audit trail.

The database lives outside version control (``state/webapp.db`` by default).
All queries use parameters; no user input is interpolated into SQL.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from flask import current_app, g

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'active', 'disabled')),
    created_at TEXT NOT NULL,
    last_login TEXT,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    user_id INTEGER,
    username TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log (ts DESC);
CREATE INDEX IF NOT EXISTS idx_users_status ON users (status);

CREATE TABLE IF NOT EXISTS mapper_scopes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    root_domains TEXT NOT NULL DEFAULT '',
    cidrs TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mapper_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope_id INTEGER,
    scope_name TEXT NOT NULL DEFAULT '',
    scope_domains TEXT NOT NULL DEFAULT '',
    scope_cidrs TEXT NOT NULL DEFAULT '',
    domains TEXT NOT NULL DEFAULT '',
    cidrs TEXT NOT NULL DEFAULT '',
    seeds TEXT NOT NULL DEFAULT '',
    active_scan INTEGER NOT NULL DEFAULT 0,
    passive_subdomains INTEGER NOT NULL DEFAULT 1,
    vuln_scan INTEGER NOT NULL DEFAULT 0,
    vuln_engines TEXT NOT NULL DEFAULT '',
    ports TEXT NOT NULL DEFAULT 'top100',
    rate INTEGER NOT NULL DEFAULT 300,
    status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'done', 'failed')),
    stage TEXT NOT NULL DEFAULT 'queued',
    progress INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT '',
    result_file TEXT NOT NULL DEFAULT '',
    summary_json TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    created_by_id INTEGER,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    retest_of INTEGER
);

CREATE INDEX IF NOT EXISTS idx_mapper_jobs_created ON mapper_jobs (id DESC);
CREATE INDEX IF NOT EXISTS idx_mapper_jobs_status ON mapper_jobs (status);

CREATE TABLE IF NOT EXISTS mapper_discoveries (
    root TEXT PRIMARY KEY,
    result_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""

DEFAULT_SETTINGS = {
    "site_name": "ASN Recon",
    "allow_registration": "1",
    "require_approval": "1",
}

USER_FIELDS = {
    "email", "password_hash", "role", "status", "last_login",
    "failed_attempts", "locked_until",
}

JOB_FIELDS = {
    "status", "stage", "progress", "error", "result_file", "summary_json",
    "started_at", "finished_at",
}

SCOPE_FIELDS = {"name", "root_domains", "cidrs", "notes", "updated_at"}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def now_iso() -> str:
    return utcnow().isoformat(timespec="seconds")


def init_db(path) -> None:
    """Create the schema and default settings if they do not exist yet."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=10)
    try:
        conn.executescript(SCHEMA)
        # Migration for databases created before retest linkage existed.
        job_columns = {
            row[1] for row in conn.execute("PRAGMA table_info(mapper_jobs)").fetchall()
        }
        if "retest_of" not in job_columns:
            conn.execute("ALTER TABLE mapper_jobs ADD COLUMN retest_of INTEGER")
        if "vuln_scan" not in job_columns:
            conn.execute("ALTER TABLE mapper_jobs ADD COLUMN vuln_scan INTEGER NOT NULL DEFAULT 0")
        if "vuln_engines" not in job_columns:
            conn.execute("ALTER TABLE mapper_jobs ADD COLUMN vuln_engines TEXT NOT NULL DEFAULT ''")
        for key, value in DEFAULT_SETTINGS.items():
            conn.execute(
                "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                (key, value),
            )
        conn.commit()
    finally:
        conn.close()


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        path = Path(current_app.config["DATABASE"])
        path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(path), timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        g.db = conn
    return g.db


def close_db(exc=None) -> None:
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


# -- settings ---------------------------------------------------------------

def get_setting(key: str, default: str = "") -> str:
    row = get_db().execute(
        "SELECT value FROM settings WHERE key = ?", (key,)
    ).fetchone()
    if row is None:
        return default
    return str(row["value"])


def get_settings() -> dict:
    values = dict(DEFAULT_SETTINGS)
    for row in get_db().execute("SELECT key, value FROM settings"):
        values[str(row["key"])] = str(row["value"])
    return values


def set_setting(key: str, value: str) -> None:
    db = get_db()
    db.execute(
        "INSERT INTO settings (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (str(key), str(value)),
    )
    db.commit()


# -- users ------------------------------------------------------------------

def get_user_by_id(user_id):
    return get_db().execute(
        "SELECT * FROM users WHERE id = ?", (user_id,)
    ).fetchone()


def find_user(identifier: str):
    return get_db().execute(
        "SELECT * FROM users WHERE username = ? OR email = ?",
        (identifier, identifier),
    ).fetchone()


def username_or_email_taken(username: str, email: str) -> bool:
    row = get_db().execute(
        "SELECT 1 FROM users WHERE username = ? OR email = ? LIMIT 1",
        (username, email),
    ).fetchone()
    return row is not None


def count_users() -> int:
    row = get_db().execute("SELECT COUNT(*) AS n FROM users").fetchone()
    return int(row["n"]) if row else 0


def count_active_admins() -> int:
    row = get_db().execute(
        "SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND status = 'active'"
    ).fetchone()
    return int(row["n"]) if row else 0


def create_user(username: str, email: str, password_hash: str,
                role: str = "user", status: str = "pending") -> int:
    db = get_db()
    cur = db.execute(
        "INSERT INTO users (username, email, password_hash, role, status, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (username, email, password_hash, role, status, now_iso()),
    )
    db.commit()
    return int(cur.lastrowid)


def list_users():
    return get_db().execute(
        "SELECT * FROM users ORDER BY "
        "CASE status WHEN 'pending' THEN 0 WHEN 'active' THEN 1 ELSE 2 END, "
        "CASE role WHEN 'admin' THEN 0 ELSE 1 END, username COLLATE NOCASE"
    ).fetchall()


def update_user(user_id: int, **fields) -> None:
    unknown = set(fields) - USER_FIELDS
    if unknown:
        raise ValueError(f"Unsupported user field(s): {', '.join(sorted(unknown))}")
    if not fields:
        return
    assignments = ", ".join(f"{name} = ?" for name in fields)
    values = list(fields.values()) + [user_id]
    db = get_db()
    db.execute(f"UPDATE users SET {assignments} WHERE id = ?", values)
    db.commit()


def delete_user(user_id: int) -> None:
    db = get_db()
    db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    db.commit()


# -- audit log --------------------------------------------------------------

def record_audit(action: str, detail: str = "", user=None,
                 username: str | None = None, ip: str = "") -> None:
    if username is None:
        username = str(user["username"]) if user is not None else "anonymous"
    user_id = int(user["id"]) if user is not None else None
    db = get_db()
    db.execute(
        "INSERT INTO audit_log (ts, user_id, username, action, detail, ip) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (now_iso(), user_id, str(username)[:80], str(action)[:80],
         str(detail)[:500], str(ip)[:64]),
    )
    db.commit()


def list_audit(limit: int = 250, query: str = ""):
    limit = max(1, min(int(limit), 1000))
    if query:
        like = f"%{query}%"
        return get_db().execute(
            "SELECT * FROM audit_log WHERE username LIKE ? OR action LIKE ? OR detail LIKE ? "
            "ORDER BY id DESC LIMIT ?",
            (like, like, like, limit),
        ).fetchall()
    return get_db().execute(
        "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()


# -- mapper scopes ----------------------------------------------------------

def list_scopes():
    return get_db().execute(
        "SELECT * FROM mapper_scopes ORDER BY name COLLATE NOCASE"
    ).fetchall()


def get_scope(scope_id):
    return get_db().execute(
        "SELECT * FROM mapper_scopes WHERE id = ?", (scope_id,)
    ).fetchone()


def find_scope_by_name(name: str):
    return get_db().execute(
        "SELECT * FROM mapper_scopes WHERE name = ?", (name,)
    ).fetchone()


def count_scopes() -> int:
    row = get_db().execute("SELECT COUNT(*) AS n FROM mapper_scopes").fetchone()
    return int(row["n"]) if row else 0


def get_discovery(root: str):
    return get_db().execute(
        "SELECT * FROM mapper_discoveries WHERE root = ?", (str(root),)
    ).fetchone()


def save_discovery(root: str, result: dict) -> None:
    now = now_iso()
    db = get_db()
    db.execute(
        "INSERT INTO mapper_discoveries (root, result_json, created_at, updated_at) "
        "VALUES (?, ?, ?, ?) "
        "ON CONFLICT(root) DO UPDATE SET result_json = excluded.result_json, "
        "updated_at = excluded.updated_at",
        (str(root), json.dumps(result, ensure_ascii=False), now, now),
    )
    db.commit()


def delete_discovery(root: str) -> None:
    db = get_db()
    db.execute("DELETE FROM mapper_discoveries WHERE root = ?", (str(root),))
    db.commit()


def create_scope(name: str, root_domains: str, cidrs: str, notes: str = "",
                 created_by: str = "") -> int:
    now = now_iso()
    db = get_db()
    cur = db.execute(
        "INSERT INTO mapper_scopes "
        "(name, root_domains, cidrs, notes, created_by, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (str(name), str(root_domains), str(cidrs), str(notes),
         str(created_by), now, now),
    )
    db.commit()
    return int(cur.lastrowid)


def ensure_default_scope(name: str, cidrs: str) -> None:
    """Seed one scope profile from the configured CIDRs on a fresh database."""
    if not str(cidrs or "").strip():
        return
    row = get_db().execute("SELECT COUNT(*) AS n FROM mapper_scopes").fetchone()
    if row is not None and int(row["n"]) == 0:
        create_scope(name, "", cidrs, "Seeded from the configured CIDRs.", "system")


def update_scope(scope_id: int, **fields) -> None:
    unknown = set(fields) - SCOPE_FIELDS
    if unknown:
        raise ValueError(f"Unsupported scope field(s): {', '.join(sorted(unknown))}")
    if not fields:
        return
    fields.setdefault("updated_at", now_iso())
    assignments = ", ".join(f"{name} = ?" for name in fields)
    values = list(fields.values()) + [scope_id]
    db = get_db()
    db.execute(f"UPDATE mapper_scopes SET {assignments} WHERE id = ?", values)
    db.commit()


def delete_scope(scope_id: int) -> None:
    db = get_db()
    db.execute("DELETE FROM mapper_scopes WHERE id = ?", (scope_id,))
    db.commit()


# -- mapper jobs ------------------------------------------------------------

def create_job(
    *,
    scope_id,
    scope_name: str,
    scope_domains: str,
    scope_cidrs: str,
    domains: str,
    cidrs: str,
    seeds: str,
    active_scan: int,
    passive_subdomains: int,
    ports: str,
    rate: int,
    created_by: str,
    created_by_id=None,
    retest_of=None,
    vuln_scan: int = 0,
    vuln_engines: str = "",
) -> int:
    db = get_db()
    cur = db.execute(
        "INSERT INTO mapper_jobs "
        "(scope_id, scope_name, scope_domains, scope_cidrs, domains, cidrs, seeds, "
        " active_scan, passive_subdomains, vuln_scan, vuln_engines, ports, rate, "
        " status, stage, progress, created_by, created_by_id, created_at, retest_of) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', 'Queued', 0, ?, ?, ?, ?)",
        (
            scope_id, str(scope_name), str(scope_domains), str(scope_cidrs),
            str(domains), str(cidrs), str(seeds), 1 if active_scan else 0,
            1 if passive_subdomains else 0, 1 if vuln_scan else 0,
            str(vuln_engines or ""), str(ports), int(rate),
            str(created_by), created_by_id, now_iso(),
            int(retest_of) if retest_of else None,
        ),
    )
    db.commit()
    return int(cur.lastrowid)


def get_job(job_id: int):
    return get_db().execute(
        "SELECT * FROM mapper_jobs WHERE id = ?", (job_id,)
    ).fetchone()


def list_jobs(limit: int = 50):
    limit = max(1, min(int(limit), 500))
    return get_db().execute(
        "SELECT * FROM mapper_jobs ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()


def list_done_jobs_for_scope(scope_id, before_id=None, exclude_id=None, limit: int = 50):
    """Completed jobs in one scope profile, newest first, for baselines/trends."""
    limit = max(1, min(int(limit), 200))
    sql = "SELECT * FROM mapper_jobs WHERE status = 'done' AND scope_id = ?"
    params: list = [scope_id]
    if before_id is not None:
        sql += " AND id < ?"
        params.append(int(before_id))
    if exclude_id is not None:
        sql += " AND id != ?"
        params.append(int(exclude_id))
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    return get_db().execute(sql, params).fetchall()


def update_job(job_id: int, **fields) -> None:
    unknown = set(fields) - JOB_FIELDS
    if unknown:
        raise ValueError(f"Unsupported job field(s): {', '.join(sorted(unknown))}")
    if not fields:
        return
    assignments = ", ".join(f"{name} = ?" for name in fields)
    values = list(fields.values()) + [job_id]
    db = get_db()
    db.execute(f"UPDATE mapper_jobs SET {assignments} WHERE id = ?", values)
    db.commit()


def delete_job(job_id: int) -> None:
    db = get_db()
    db.execute("DELETE FROM mapper_jobs WHERE id = ?", (job_id,))
    db.commit()


def mark_interrupted_jobs() -> None:
    """Fail jobs left queued/running by a previous server process."""
    db = get_db()
    db.execute(
        "UPDATE mapper_jobs SET status = 'failed', stage = 'Failed', progress = 100, "
        "error = 'Interrupted by a server restart. Start a new mapping job.', "
        "finished_at = ? WHERE status IN ('queued', 'running')",
        (now_iso(),),
    )
    db.commit()


# -- direct connection helpers for the background worker --------------------

def _direct_connect(db_path):
    conn = sqlite3.connect(str(db_path), timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def get_job_at(db_path, job_id: int):
    conn = _direct_connect(db_path)
    try:
        return conn.execute(
            "SELECT * FROM mapper_jobs WHERE id = ?", (job_id,)
        ).fetchone()
    finally:
        conn.close()


def update_job_at(db_path, job_id: int, **fields) -> None:
    unknown = set(fields) - JOB_FIELDS
    if unknown:
        raise ValueError(f"Unsupported job field(s): {', '.join(sorted(unknown))}")
    if not fields:
        return
    assignments = ", ".join(f"{name} = ?" for name in fields)
    values = list(fields.values()) + [job_id]
    conn = _direct_connect(db_path)
    try:
        conn.execute(f"UPDATE mapper_jobs SET {assignments} WHERE id = ?", values)
        conn.commit()
    finally:
        conn.close()
