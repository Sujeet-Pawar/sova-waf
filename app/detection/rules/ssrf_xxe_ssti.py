from __future__ import annotations

import re

from ._base import Hit, scan

_PATTERNS = [
    (re.compile(r"(?i)(169\.254\.169\.254|metadata\.google\.internal|latest/meta-data)"), 0.95, "ssrf.metadata"),
    (re.compile(r"(?i)(file://|gopher://|dict://)"), 0.90, "ssrf.scheme"),
    (re.compile(r"(?i)<!ENTITY\b"), 0.95, "xxe.entity"),
    (re.compile(r"(?i)SYSTEM\s+[\"'](file|http|expect):"), 0.95, "xxe.system"),
    (re.compile(r"\{\{[^}]{0,40}\}\}"), 0.85, "ssti.python"),
    (re.compile(r"\$\{[^}]{0,40}\}"), 0.85, "ssti.dollar"),
]


def detect(text: str) -> list[Hit]:
    return scan(_PATTERNS, text)
