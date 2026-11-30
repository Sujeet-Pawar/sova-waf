from __future__ import annotations

import hashlib
import time
from collections import defaultdict, deque


class SessionTracker:
    def __init__(self, max_sessions: int = 10_000, ttl: float = 3600.0):
        self.max_sessions = max_sessions
        self.ttl = ttl
        self._store: dict[str, dict] = {}

    def key(self, cookie: str, ip: str, ua: str) -> str:
        raw = f"{cookie}|{ip}|{ua}".encode()
        return hashlib.sha256(raw).hexdigest()[:32]

    def observe(self, key: str, path: str, method: str, status: int | None = None) -> dict:
        now = time.time()
        sess = self._store.get(key)
        if sess is None:
            sess = {
                "ts": deque(maxlen=200),
                "paths": deque(maxlen=200),
                "methods": deque(maxlen=200),
                "status": deque(maxlen=200),
            }
            self._store[key] = sess
        sess["ts"].append(now)
        sess["paths"].append(path)
        sess["methods"].append(method)
        if status is not None:
            sess["status"].append(status)
        self._evict(now)
        return self.snapshot(key)

    def snapshot(self, key: str) -> dict:
        sess = self._store.get(key)
        if not sess or not sess["ts"]:
            return {"rate_10": 0, "rate_60": 0, "fails": 0, "n404": 0, "methods": 0, "endpoints": 0, "switches": 0, "idle": 0, "score": 0.0}
        now = time.time()
        ts = list(sess["ts"])
        rate_10 = sum(1 for t in ts if now - t <= 10)
        rate_60 = sum(1 for t in ts if now - t <= 60)
        fails = sum(1 for s in sess["status"] if isinstance(s, int) and s >= 400)
        n404 = len({p for p, s in zip(sess["paths"], sess["status"]) if s == 404})
        methods = len(set(sess["methods"]))
        endpoints = len(set(sess["paths"]))
        switches = sum(1 for a, b in zip(list(sess["methods"]), list(sess["methods"])[1:]) if a != b)
        idle = now - ts[-1]
        return {
            "rate_10": rate_10,
            "rate_60": rate_60,
            "fails": fails,
            "n404": n404,
            "methods": methods,
            "endpoints": endpoints,
            "switches": switches,
            "idle": idle,
            "score": 0.0,
        }

    def _evict(self, now: float) -> None:
        dead = [k for k, v in self._store.items() if not v["ts"] or now - v["ts"][-1] > self.ttl]
        for k in dead:
            self._store.pop(k, None)
        if len(self._store) > self.max_sessions:
            oldest = sorted(self._store, key=lambda k: self._store[k]["ts"][-1] if self._store[k]["ts"] else 0)
            for k in oldest[: len(self._store) - self.max_sessions]:
                self._store.pop(k, None)
