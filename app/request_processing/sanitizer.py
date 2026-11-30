from __future__ import annotations

import re

SECRET_KEYS = (
    "authorization",
    "cookie",
    "set-cookie",
    "password",
    "passwd",
    "token",
    "secret",
    "card",
    "otp",
    "api_key",
    "apikey",
    "x-api-key",
    "x-csrf-token",
    "refresh_token",
    "access_token",
)

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
BEARER_RE = re.compile(r"(?i)bearer\s+\S+")

MAX_BODY = 1_000_000


def sanitize(text: str, max_len: int = MAX_BODY) -> tuple[str, dict[str, int]]:
    flags = {"null_bytes": 0, "controls": 0, "truncated": 0}
    if text is None:
        return "", flags
    flags["null_bytes"] = text.count("\x00")
    flags["controls"] = sum(1 for c in text if ord(c) < 32 and c not in "\t\r\n")
    cleaned = text.replace("\x00", "")
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len]
        flags["truncated"] = 1
    return cleaned, flags


def redact_secrets(headers: dict[str, str], body: str = "") -> tuple[dict[str, str], str]:
    out_h = {}
    for k, v in headers.items():
        lk = k.lower()
        if any(s in lk for s in SECRET_KEYS):
            out_h[k] = "<REDACTED>"
        else:
            out_h[k] = v
    out_b = JWT_RE.sub("<JWT>", body)
    out_b = BEARER_RE.sub("Bearer <AUTH>", out_b)
    for key in ("password", "refresh_token", "access_token", "token"):
        out_b = re.sub(rf'("{key}"\s*:\s*")[^"]+"', rf'\1<REDACTED>"', out_b, flags=re.I)
    return out_h, out_b


def payload_for_model(method: str, path: str, query: str, body: str) -> str:
    """Headers excluded. JWT-shaped strings replaced so they are not anomalies."""
    blob = f"{method} {path}"
    if query:
        blob += "?" + query
    if body:
        blob += "\n" + body
    blob = JWT_RE.sub("<JWT>", blob)
    blob = BEARER_RE.sub("Bearer <AUTH>", blob)
    return blob
