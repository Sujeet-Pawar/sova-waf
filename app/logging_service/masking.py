from __future__ import annotations

from copy import deepcopy
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from app.request_processing.sanitizer import redact_secrets
from app.request_processing.sanitizer import SECRET_KEYS, JWT_RE, BEARER_RE


def sensitive(key: str) -> bool:
    if key == "top_tokens":
        return False
    return any(s in key.lower() for s in SECRET_KEYS) or key.lower() in {"code", "state"}


def mask_text(value: str) -> str:
    value = JWT_RE.sub("<JWT>", value)
    value = BEARER_RE.sub("Bearer <REDACTED>", value)
    keys = "|".join(re.escape(k) for k in SECRET_KEYS) + "|code|state"
    value = re.sub(rf'(?i)([\w-]*(?:{keys})[\w-]*\s*[=:]\s*)[^&\s,}}]+', r'\1<REDACTED>', value)
    value = re.sub(rf'(?i)("[\w-]*(?:{keys})[\w-]*"\s*:\s*")[^"]*', r'\1<REDACTED>', value)
    return value


def mask_value(value):
    if isinstance(value, dict):
        return {k: "<REDACTED>" if sensitive(k) else mask_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [mask_value(v) for v in value]
    return mask_text(value) if isinstance(value, str) else value


def mask_event(event: dict) -> dict:
    e = mask_value(deepcopy(event))
    if event.get("url"):
        p = urlsplit(event["url"])
        query = urlencode([(k, "<REDACTED>" if sensitive(k) else mask_text(v))
                           for k, v in parse_qsl(p.query, keep_blank_values=True)])
        host = p.netloc.rsplit("@", 1)[-1]
        e["url"] = urlunsplit((p.scheme, host, mask_text(p.path), query, ""))
    headers = e.get("headers") or {}
    body = e.get("body") or ""
    h, b = redact_secrets(headers, body)
    e["headers"] = h
    e["body"] = b[:2000]
    return e
