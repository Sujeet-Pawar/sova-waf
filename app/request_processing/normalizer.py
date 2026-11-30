from __future__ import annotations

import re
import unicodedata
from urllib.parse import unquote

_HEX_ESC = re.compile(r"\\x([0-9a-fA-F]{2})")
_UNICODE_ESC = re.compile(r"\\u([0-9a-fA-F]{4})")


def _try_unquote(s: str) -> str:
    try:
        return unquote(s)
    except Exception:
        return s


def normalize_text(text: str, max_rounds: int = 5) -> tuple[str, int]:
    if not text:
        return "", 0
    cur = text
    rounds = 0
    for _ in range(max_rounds):
        nxt = _try_unquote(cur)
        nxt = _HEX_ESC.sub(lambda m: chr(int(m.group(1), 16)), nxt)
        nxt = _UNICODE_ESC.sub(lambda m: chr(int(m.group(1), 16)), nxt)
        nxt = nxt.replace("\\", "/")
        nxt = unicodedata.normalize("NFKC", nxt)
        if nxt == cur:
            break
        cur = nxt
        rounds += 1
    return cur, rounds


def parse_discrepancy(raw: str, normalized: str) -> float:
    if not raw:
        return 0.0
    # Length expansion from decoding is common for %XX; do not treat modest expansion as attack.
    ratio = abs(len(normalized) - len(raw)) / max(len(raw), 1)
    return min(1.0, ratio)
