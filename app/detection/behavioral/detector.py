from __future__ import annotations

from .session_tracker import SessionTracker


def heuristic_score(snap: dict) -> float:
    score = 0.0
    r10 = snap.get("rate_10", 0)
    if r10 >= 30:
        score = max(score, 0.90)
    elif r10 >= 15:
        score = max(score, 0.70)
    elif r10 >= 8:
        score = max(score, 0.45)
    if snap.get("rate_60", 0) >= 120:
        score = max(score, 0.85)
    fails = snap.get("fails", 0)
    if fails >= 20:
        score = max(score, 0.80)
    elif fails >= 8:
        score = max(score, 0.55)
    n404 = snap.get("n404", 0)
    if n404 >= 40:
        score = max(score, 0.90)
    elif n404 >= 15:
        score = max(score, 0.65)
    if snap.get("methods", 0) >= 4 and snap.get("endpoints", 0) >= 20:
        score = max(score, 0.60)
    snap["score"] = score
    return score
