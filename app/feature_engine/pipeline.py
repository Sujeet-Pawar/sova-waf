from __future__ import annotations

import math
import re
from collections import Counter

import numpy as np

from app.request_processing.normalizer import normalize_text, parse_discrepancy
from app.request_processing.parser import ParsedRequest
from app.request_processing.sanitizer import JWT_RE, payload_for_model
from app.feature_engine.request_features import FEATURE_DIM, RAW_DIM, SCHEMA_VERSION, VIEW_DIM

_VIDEO_ID = re.compile(r"(?:^|&)v=[\w-]{11}(?:&|$)")
_JWT = JWT_RE


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def _ratio(s: str, pred) -> float:
    if not s:
        return 0.0
    return sum(1 for ch in s if pred(ch)) / len(s)


class FeaturePipeline:
    dim = FEATURE_DIM
    schema = SCHEMA_VERSION

    def transform(self, req: ParsedRequest, session: dict | None = None, cls_vec: np.ndarray | None = None) -> np.ndarray:
        session = session or {}
        payload = payload_for_model(req.method, req.path, req.query, req.body)
        norm, rounds = normalize_text(payload)
        disc = parse_discrepancy(payload, norm)
        headers = req.headers or {}
        auth = headers.get("authorization", "")
        has_jwt = 1.0 if _JWT.search(auth) or _JWT.search(req.body or "") else 0.0
        has_bearer = 1.0 if auth.lower().startswith("bearer ") else 0.0
        has_cookie = 1.0 if "cookie" in headers else 0.0
        has_csrf = 1.0 if "x-csrf-token" in headers else 0.0
        video = 1.0 if _VIDEO_ID.search(req.query or "") or "/watch" in req.path or "googlevideo" in (req.host or req.url) else 0.0

        methods = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]
        mvec = [1.0 if req.method == m else 0.0 for m in methods]

        path, query, body = req.path, req.query, req.body or ""
        raw = mvec + [
            min(len(path) / 200, 1.0),
            min(len(query) / 400, 1.0),
            min(len(body) / 2000, 1.0),
            min(len(headers) / 20, 1.0),
            min(_entropy(path) / 6, 1.0),
            min(_entropy(query) / 6, 1.0),
            min(_entropy(body[:2000]) / 6, 1.0),
            _ratio(payload, str.isdigit),
            _ratio(payload, lambda c: c in "<>\"'`;|&"),
            _ratio(payload, str.isalpha),
            min(path.count("/") / 12, 1.0),
            min(query.count("=") / 15, 1.0),
            has_jwt,
            has_bearer,
            has_cookie,
            has_csrf,
            video,
            min(rounds / 5, 1.0),
            disc,
            1.0 if "%00" in payload or "\x00" in (req.body or "") else 0.0,
            1.0 if payload.lstrip().startswith("{") or payload.lstrip().startswith("[") else 0.0,
            1.0 if "application/json" in headers.get("content-type", "") else 0.0,
            min(_entropy(headers.get("user-agent", "")) / 6, 1.0),
            min(payload.lower().count("select") / 3, 1.0),
            min(payload.lower().count("script") / 3, 1.0),
            min((payload.count("%") / max(len(payload), 1)) * 10, 1.0),
            1.0 if req.method == "OPTIONS" else 0.0,
            1.0 if "oauth" in path.lower() else 0.0,
            1.0 if path.startswith("/api") else 0.0,
            min(len(norm) / max(len(payload), 1), 2.0) / 2.0,
        ]
        # pad/truncate to RAW_DIM
        if len(raw) < RAW_DIM:
            raw = raw + [0.0] * (RAW_DIM - len(raw))
        raw = raw[:RAW_DIM]

        lexical = [
            min(len(payload.split()) / 80, 1.0),
            min(_entropy(payload) / 6, 1.0),
            _ratio(payload, lambda c: not c.isalnum()),
            min(path.count("/") / 12, 1.0),
            min(query.count("&") / 12, 1.0),
            min(len(path) / 120, 1.0),
            1.0 if ".." in path or ".." in query else 0.0,
            has_jwt,
        ]
        if cls_vec is None:
            semantic = [0.0] * VIEW_DIM
        else:
            v = np.asarray(cls_vec, dtype=float).ravel()
            semantic = list(v[:VIEW_DIM]) if v.size else [0.0] * VIEW_DIM
            if len(semantic) < VIEW_DIM:
                semantic += [0.0] * (VIEW_DIM - len(semantic))
        behavioral = [
            min(session.get("rate_10", 0) / 30, 1.0),
            min(session.get("rate_60", 0) / 120, 1.0),
            min(session.get("fails", 0) / 20, 1.0),
            min(session.get("n404", 0) / 40, 1.0),
            min(session.get("methods", 1) / 6, 1.0),
            min(session.get("endpoints", 1) / 25, 1.0),
            min(session.get("switches", 0) / 10, 1.0),
            float(session.get("score", 0.0)),
        ]
        statistical = [
            _ratio(payload, lambda c: ord(c) < 128),
            min((payload.count(" ") + payload.count("\t")) / max(len(payload), 1) * 8, 1.0),
            min(payload.count("/") / 20, 1.0),
            min(payload.count("=") / 20, 1.0),
            min(len(set(payload[:200])) / 80, 1.0),
            min(len(body) / (len(payload) + 1), 1.0),
            disc,
            video,
        ]
        contextual = [
            min(session.get("idle", 0) / 3600, 1.0),
            has_bearer,
            has_cookie,
            video,
            1.0 if "youtube" in (req.host or req.url).lower() else 0.0,
            1.0 if req.client_ip.startswith("127.") else 0.0,
            min(_entropy(headers.get("user-agent", "")) / 6, 1.0),
            1.0 if req.method in ("GET", "HEAD", "OPTIONS") else 0.0,
        ]
        vec = np.array(lexical + semantic + behavioral + statistical + contextual + raw, dtype=np.float32)
        if vec.size < FEATURE_DIM:
            vec = np.pad(vec, (0, FEATURE_DIM - vec.size))
        return vec[:FEATURE_DIM]
