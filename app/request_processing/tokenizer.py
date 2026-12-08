from __future__ import annotations

from .sanitizer import payload_for_model

VOCAB = 256
MASK_ID = 255
MAX_SEQ = 512


def request_token_ids(
    method: str,
    path: str,
    query: str = "",
    body: str = "",
    max_len: int = MAX_SEQ,
    *, pad: bool = True,
) -> list[int]:
    text = payload_for_model(method, path, query, body)
    raw = text.encode("utf-8", errors="replace")[:max_len]
    ids = [b if b < MASK_ID else 254 for b in raw]
    if pad and len(ids) < max_len:
        ids = ids + [0] * (max_len - len(ids))
    return ids
