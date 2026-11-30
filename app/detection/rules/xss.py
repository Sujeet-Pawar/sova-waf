from __future__ import annotations

import re

from ._base import Hit, scan

_PATTERNS = [
    (re.compile(r"(?i)<script\b"), 0.95, "xss.script"),
    (re.compile(r"(?i)on(error|load|click|mouseover)\s*="), 0.9, "xss.handler"),
    (re.compile(r"(?i)javascript\s*:"), 0.9, "xss.jsurl"),
    (re.compile(r"(?i)<(svg|iframe|object|embed)\b"), 0.85, "xss.tag"),
    (re.compile(r"(?i)expression\s*\("), 0.8, "xss.expression"),
    (re.compile(r"(?i)document\.(cookie|location)"), 0.75, "xss.dom"),
]


def detect(text: str) -> list[Hit]:
    return scan(_PATTERNS, text)
