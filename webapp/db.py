"""SQLite storage for the web dashboard: accounts, settings and audit trail.

The database lives outside version control (``state/webapp.db`` by default).
All queries use parameters; no user input is interpolated into SQL.
"""

from __future__ import annotations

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
