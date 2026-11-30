from __future__ import annotations

import re
from urllib.parse import unquote

from ._base import Hit, scan

# Only percent-encoded CRLF is evidence; raw CR/LF is HTTP framing.
_PATTERNS = [
    (re.compile(r"(?i)%0d%0a\s*(set-cookie|location|content-type)\s*:"), 0.95, "crlf.header"),
    (re.compile(r"(?i)%0d%0a%0d%0a"), 0.90, "crlf.splitting"),
    (re.compile(r"(?i)%0d%0a"), 0.55, "crlf.raw"),
]


def detect(text: str) -> list[Hit]:
    hits = []
    for _ in range(6):
        hits.extend(scan(_PATTERNS, text))
        decoded = unquote(text)
        # Interpret CRLF only when it came from encoded input, never body framing.
        if re.search(r"(?i)%0d%0a", text):
            hits.extend(scan(_PATTERNS, decoded.replace("\r\n", "%0d%0a")))
        if decoded == text:
            break
        text = decoded
    return hits
