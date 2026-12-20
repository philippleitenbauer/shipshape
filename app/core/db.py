"""SQLite persistence (WAL mode, one connection per thread)."""
from __future__ import annotations

import contextlib
import os
import sqlite3
import threading
from typing import Any, Iterator

from .util import jdump, jload, now

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);

-- ---------------------------------------------------------------- hub
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    pw_hash TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    last_seen REAL NOT NULL,
    ip TEXT, user_agent TEXT
);
CREATE TABLE IF NOT EXISTS hosts (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,                  -- local | agent | demo
    token_hash TEXT,
    created_at REAL NOT NULL,
    last_seen REAL,
    last_ip TEXT,
    agent_version TEXT,
    info TEXT,
    report TEXT,
    report_hash TEXT,
    report_at REAL,
    enabled INTEGER NOT NULL DEFAULT 1,
    offline_notified INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL,
    type TEXT NOT NULL,
    params TEXT,
    origin TEXT NOT NULL,                -- user | schedule | auto | system
    requested_by TEXT,
    status TEXT NOT NULL,                -- queued | dispatched | running | success | warning | failed | cancelled | lost
    progress TEXT,
    log TEXT NOT NULL DEFAULT '',
    result TEXT,
    created_at REAL NOT NULL,
    dispatched_at REAL,
    started_at REAL,
    finished_at REAL,
    updated_at REAL NOT NULL,
    notified INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS jobs_host_status ON jobs(host_id, status);
CREATE INDEX IF NOT EXISTS jobs_created ON jobs(created_at);
CREATE TABLE IF NOT EXISTS policies (
    host_id TEXT NOT NULL,
    target TEXT NOT NULL,                -- project:<name> | container:<name>
    policy TEXT NOT NULL,                -- auto | notify | ignore
    updated_at REAL NOT NULL,
    PRIMARY KEY (host_id, target)
);
CREATE TABLE IF NOT EXISTS vuln_ignores (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vuln_id TEXT NOT NULL,
    scope TEXT NOT NULL,                 -- * or repository name
    reason TEXT,
    created_by TEXT,
    created_at REAL NOT NULL,
    expires_at REAL
);
CREATE TABLE IF NOT EXISTS notified (key TEXT PRIMARY KEY, first_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS enrich (
    vuln_id TEXT PRIMARY KEY,
    kev INTEGER NOT NULL DEFAULT 0,
    kev_added TEXT,
    kev_ransomware INTEGER NOT NULL DEFAULT 0,
    epss REAL,
    epss_percentile REAL,
    updated_at REAL NOT NULL
);

-- ---------------------------------------------------------------- node
CREATE TABLE IF NOT EXISTS n_images (
    image_id TEXT PRIMARY KEY,
    refs TEXT,
    scanned_at REAL,
    status TEXT,                          -- ok | error
    error TEXT,
    os TEXT,
    vulns TEXT,
    scanner_version TEXT
);
CREATE TABLE IF NOT EXISTS n_updates (
    ref TEXT PRIMARY KEY,
    data TEXT NOT NULL,
    remote_digest TEXT,
    remote_first_seen REAL,
    blocked_digest TEXT,
    checked_at REAL,
    tags_checked_at REAL,
    newer TEXT
);
CREATE TABLE IF NOT EXISTS n_candidates (
    key TEXT PRIMARY KEY,                 -- repo@digest
    scanned_at REAL NOT NULL,
    summary TEXT,
    error TEXT
);
CREATE TABLE IF NOT EXISTS n_projects (name TEXT PRIMARY KEY, data TEXT NOT NULL, probed_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS n_state (key TEXT PRIMARY KEY, value TEXT);
"""


class DB:
    def __init__(self, path: str):
        self.path = path
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)
        self._local = threading.local()
        self.write_lock = threading.RLock()
        with self.write_lock:
            c = self.conn()
            c.executescript(SCHEMA)   # executescript manages its own transaction
            c.execute("INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    # ------------------------------------------------------------ connections
    def conn(self) -> sqlite3.Connection:
        c = getattr(self._local, "conn", None)
        if c is None:
            c = sqlite3.connect(self.path, timeout=30, isolation_level=None, check_same_thread=False)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA synchronous=NORMAL")
            c.execute("PRAGMA busy_timeout=30000")
            c.execute("PRAGMA foreign_keys=ON")
            self._local.conn = c
        return c

    @contextlib.contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        with self.write_lock:
            c = self.conn()
            c.execute("BEGIN IMMEDIATE")
            try:
                yield c
            except BaseException:
                c.execute("ROLLBACK")
                raise
            else:
                c.execute("COMMIT")

    def execute(self, sql: str, params: tuple | dict = ()) -> int:
        with self.write_lock:
            cur = self.conn().execute(sql, params)
            return cur.rowcount

    def query(self, sql: str, params: tuple | dict = ()) -> list[dict]:
        return [dict(r) for r in self.conn().execute(sql, params).fetchall()]

    def one(self, sql: str, params: tuple | dict = ()) -> dict | None:
        r = self.conn().execute(sql, params).fetchone()
        return dict(r) if r else None

    def scalar(self, sql: str, params: tuple | dict = ()) -> Any:
        r = self.conn().execute(sql, params).fetchone()
        return r[0] if r else None

    # ------------------------------------------------------------ key/value helpers
    def kv_get(self, table: str, key: str, default: Any = None) -> Any:
        assert table in ("settings", "n_state", "meta")
        row = self.one(f"SELECT value FROM {table} WHERE key=?", (key,))
        return jload(row["value"], default) if row else default

    def kv_set(self, table: str, key: str, value: Any) -> None:
        assert table in ("settings", "n_state", "meta")
        self.execute(
            f"INSERT INTO {table}(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, jdump(value)),
        )

    def kv_del(self, table: str, key: str) -> None:
        assert table in ("settings", "n_state", "meta")
        self.execute(f"DELETE FROM {table} WHERE key=?", (key,))

    def close(self) -> None:
        c = getattr(self._local, "conn", None)
        if c is not None:
            c.close()
            self._local.conn = None


def ts() -> float:
    return now()
