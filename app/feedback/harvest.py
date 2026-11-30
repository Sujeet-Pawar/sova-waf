from __future__ import annotations

from app.storage.hot import HotStore


def harvest_labels(store: HotStore, quota: int = 50) -> list[dict]:
    # Labels live in SQLite; training notebooks re-read JSONL + feedback later.
    with store._lock:
        cur = store.conn.execute(
            "SELECT request_id, label, ts FROM feedback ORDER BY ts DESC LIMIT ?", (quota,)
        )
        cols = [c[0] for c in cur.description]
        return [dict(zip(cols, r)) for r in cur.fetchall()]
