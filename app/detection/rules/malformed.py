from __future__ import annotations

import re

from app.request_processing.parser import ParsedRequest
from ._base import Hit, scan

_PATTERNS = [
    (re.compile(r"%00|\\x00|\x00"), 0.90, "malformed.null"),
]


def detect(text: str) -> list[Hit]:
    return scan(_PATTERNS, text)


def meta_hits(req: ParsedRequest, discrepancy: float, rounds: int) -> list[Hit]:
    hits: list[Hit] = []
    if len(req.body) > 1_000_000:
        hits.append(Hit("malformed.oversize", 0.95, "body", 0, 0))
    # Keep discrepancy BELOW hard-hit so AT%2526T search is not blocked.
    if discrepancy > 0.5 or rounds >= 4:
        hits.append(Hit("malformed.discrepancy", 0.60, f"disc={discrepancy:.2f}", 0, 0))
    return hits
