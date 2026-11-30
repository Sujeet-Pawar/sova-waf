from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  username TEXT PRIMARY KEY,
  password TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sites (
  id TEXT PRIMARY KEY,
  name TEXT,
  origin TEXT NOT NULL,
  fail_closed INTEGER DEFAULT 1,
  created REAL
);
CREATE TABLE IF NOT EXISTS requests (
  id TEXT PRIMARY KEY,
  ts REAL,
  method TEXT,
  url TEXT,
  path TEXT,
  action TEXT,
  fused REAL,
  rule REAL,
  iforest REAL,
  transformer REAL,
  behavioral REAL,
  explanation TEXT,
  latency_ms REAL,
  client_ip TEXT
);
CREATE TABLE IF NOT EXISTS feedback (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  request_id TEXT,
  label TEXT,
  ts REAL
);
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL,
  message TEXT,
  severity TEXT
);
"""


class HotStore:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def add_request(self, row: dict) -> None:
        with self._lock:
            self.conn.execute(
                """INSERT OR REPLACE INTO requests
                (id, ts, method, url, path, action, fused, rule, iforest, transformer, behavioral, explanation, latency_ms, client_ip)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    row["id"],
                    row.get("ts", time.time()),
                    row.get("method"),
                    row.get("url"),
                    row.get("path"),
                    row.get("action"),
                    row.get("fused"),
                    row.get("rule"),
                    row.get("iforest"),
                    row.get("transformer"),
                    row.get("behavioral"),
                    json.dumps(row.get("explanation") or {}),
                    row.get("latency_ms"),
                    row.get("client_ip"),
                ),
            )
            self.conn.commit()

    def recent(self, limit: int = 100, action: str | None = None) -> list[dict]:
        q = "SELECT id, ts, method, url, path, action, fused, rule, iforest, transformer, behavioral, explanation, latency_ms, client_ip FROM requests"
        args: list = []
        if action:
            q += " WHERE action = ?"
            args.append(action)
        q += " ORDER BY ts DESC LIMIT ?"
        args.append(limit)
        with self._lock:
            cur = self.conn.execute(q, args)
            cols = [c[0] for c in cur.description]
            rows = []
            for r in cur.fetchall():
                d = dict(zip(cols, r))
                d["explanation"] = json.loads(d["explanation"] or "{}")
                rows.append(d)
            return rows

    def stats(self) -> dict:
        with self._lock:
            total = self.conn.execute("SELECT COUNT(*) FROM requests").fetchone()[0]
            by = dict(self.conn.execute("SELECT action, COUNT(*) FROM requests GROUP BY action").fetchall())
        return {"total": total, "by_action": by}

    def add_site(self, site_id: str, name: str, origin: str, fail_closed: bool = True) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO sites (id, name, origin, fail_closed, created) VALUES (?,?,?,?,?)",
                (site_id, name, origin.rstrip("/"), int(fail_closed), time.time()),
            )
            self.conn.commit()

    def list_sites(self) -> list[dict]:
        with self._lock:
            cur = self.conn.execute("SELECT id, name, origin, fail_closed, created FROM sites")
            cols = [c[0] for c in cur.description]
            return [dict(zip(cols, r)) for r in cur.fetchall()]

    def get_site(self, site_id: str) -> dict | None:
        with self._lock:
            cur = self.conn.execute(
                "SELECT id, name, origin, fail_closed, created FROM sites WHERE id=?", (site_id,)
            )
            row = cur.fetchone()
            if not row:
                return None
            cols = [c[0] for c in cur.description]
            return dict(zip(cols, row))

    def delete_site(self, site_id: str) -> None:
        with self._lock:
            self.conn.execute("DELETE FROM sites WHERE id=?", (site_id,))
            self.conn.commit()

    def add_feedback(self, request_id: str, label: str) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT INTO feedback (request_id, label, ts) VALUES (?,?,?)",
                (request_id, label, time.time()),
            )
            self.conn.commit()

    def add_alert(self, message: str, severity: str = "high") -> None:
        with self._lock:
            self.conn.execute(
                "INSERT INTO alerts (ts, message, severity) VALUES (?,?,?)",
                (time.time(), message, severity),
            )
            self.conn.commit()

    def list_alerts(self, limit: int = 50) -> list[dict]:
        with self._lock:
            cur = self.conn.execute(
                "SELECT id, ts, message, severity FROM alerts ORDER BY ts DESC LIMIT ?", (limit,)
            )
            cols = [c[0] for c in cur.description]
            return [dict(zip(cols, r)) for r in cur.fetchall()]
