from __future__ import annotations

import re

from ._base import Hit, scan

_PATTERNS = [
    (re.compile(r"(?i)(;\s*(cat|ls|id|whoami|nc|bash|sh|cmd)\b)|(\|\s*(cat|whoami|id|bash)\b)"), 0.95, "cmdi.chain"),
    (re.compile(r"(?i)(`[^`]{0,40}`|\$\([^)]{0,40}\))"), 0.80, "cmdi.backticks"),
    (re.compile(r"(?i)(/bin/(sh|bash)|cmd\.exe|powershell)"), 0.90, "cmdi.shell"),
    (re.compile(r"(?i)\b(wget|curl)\b.+\b(http|file):"), 0.45, "cmdi.fetch"),
]


def detect(text: str) -> list[Hit]:
    return scan(_PATTERNS, text)
