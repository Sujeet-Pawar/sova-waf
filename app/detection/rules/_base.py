from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Hit:
    rule_id: str
    score: float
    span: str
    start: int
    end: int


def scan(patterns, text: str) -> list[Hit]:
    hits: list[Hit] = []
    if not text:
        return hits
    for rx, score, rid in patterns:
        for m in rx.finditer(text):
            hits.append(Hit(rid, score, m.group(0)[:200], m.start(), m.end()))
    return hits
