from __future__ import annotations

import re

from ._base import Hit, scan

_PATTERNS = [
    (re.compile(r"""(?:^|(?<=[=\s"']))/etc/shadow(?=$|[?&\s"'])"""), 0.95, "trav.sensitive"),
    (re.compile(r"(?i)(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/)"), 0.90, "trav.dotdot"),
    (re.compile(r"(?i)(etc/passwd|windows/win\.ini|boot\.ini)"), 0.95, "trav.sensitive"),
]


def detect(text: str) -> list[Hit]:
    return scan(_PATTERNS, text)
